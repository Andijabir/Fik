#!/usr/bin/env ruby
# frozen_string_literal: true
# fik v1.0.0 - Zero-dependency MCP + REST API host bridge over Cloudflare Quick Tunnel.
# Requires Ruby 2.7+ (standard library only). Designed for cPanel, Plesk, DirectAdmin, and Linux/macOS shells.

require 'digest'
require 'fileutils'
require 'json'
require 'open3'
require 'openssl'
require 'rbconfig'
require 'securerandom'
require 'socket'
require 'time'
require 'timeout'
require 'uri'
require 'webrick'

VERSION = '1.0.0'
REPO_URL = 'https://github.com/Andijabir/Fik'
FIK_DIR = File.join(Dir.home, '.fik')
BIN_DIR = File.join(FIK_DIR, 'bin')
STATE_FILE = File.join(FIK_DIR, 'state.json')
LOG_FILE = File.join(FIK_DIR, 'fik.log')
SERVER_LOG_FILE = File.join(FIK_DIR, 'server.log')
TUNNEL_LOG_FILE = File.join(FIK_DIR, 'tunnel.log')
MAX_BODY_BYTES = 1024 * 1024
MAX_READ_BYTES = 512 * 1024
MAX_SHELL_OUTPUT = 128 * 1024

def ensure_dirs
  FileUtils.mkdir_p(FIK_DIR, mode: 0o700)
  FileUtils.mkdir_p(BIN_DIR, mode: 0o700)
end

def read_state
  JSON.parse(File.read(STATE_FILE))
rescue StandardError
  nil
end

def write_state(state)
  ensure_dirs
  File.write(STATE_FILE, JSON.pretty_generate(state))
  File.chmod(0o600, STATE_FILE)
rescue StandardError
  nil
end

def process_alive?(pid)
  return false unless pid.is_a?(Integer) && pid.positive?

  Process.kill(0, pid)
  true
rescue Errno::ESRCH, Errno::EPERM
  false
end

def kill_pid(pid)
  return unless process_alive?(pid)

  Process.kill('TERM', pid)
  deadline = Time.now + 2
  sleep 0.05 while Time.now < deadline && process_alive?(pid)
  Process.kill('KILL', pid) if process_alive?(pid)
rescue Errno::ESRCH, Errno::EPERM
  nil
end

def stop_existing_session
  state = read_state
  return false unless state

  had_live = process_alive?(state['tunnelPid']) || process_alive?(state['serverPid'])
  kill_pid(state['tunnelPid'])
  kill_pid(state['serverPid'])
  File.delete(STATE_FILE) if File.exist?(STATE_FILE)
  had_live
end

def sha256_bin(value)
  Digest::SHA256.digest(value.to_s)
end

def verify_bearer(req, expected_key)
  auth = req['Authorization'].to_s
  alt = req['X-Api-Key'].to_s
  candidate = auth.downcase.start_with?('bearer ') ? auth[7..].strip : alt.strip
  return false if candidate.empty?

  a = sha256_bin(candidate)
  b = sha256_bin(expected_key)
  OpenSSL.fixed_length_secure_compare(a, b)
rescue StandardError
  false
end

def resolve_confined_path(root_dir, rel_path = '.')
  real_root = File.realpath(root_dir)
  rel = rel_path.is_a?(String) && !rel_path.empty? ? rel_path : '.'
  candidate = File.expand_path(rel, real_root)

  unless candidate == real_root || candidate.start_with?(real_root + File::SEPARATOR)
    raise 'Path escapes the configured host root directory.'
  end

  probe = candidate
  until File.exist?(probe)
    parent = File.dirname(probe)
    break if parent == probe

    probe = parent
  end

  if File.exist?(probe)
    real_probe = File.realpath(probe)
    unless real_probe == real_root || real_probe.start_with?(real_root + File::SEPARATOR)
      raise 'Symlink escapes the configured host root directory.'
    end
  end

  [real_root, candidate]
end

def relative_to(root, target)
  return '.' if target == root

  target.sub(/\A#{Regexp.escape(root + File::SEPARATOR)}/, '')
end

def tool_definitions(config)
  tools = [
    { name: 'host_info', description: 'Return OS, hostname, Ruby version, root directory, disk usage, and active permission mode.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
    { name: 'fs_list', description: 'List files and directories inside the confined host root.',
      inputSchema: { type: 'object', properties: { path: { type: 'string', description: 'Relative path from host root (defaults to ".")' } }, additionalProperties: false } },
    { name: 'fs_read', description: 'Read a UTF-8 file inside the confined host root (capped at 512 KB).',
      inputSchema: { type: 'object', properties: { path: { type: 'string', description: 'Relative file path from host root' } }, required: ['path'], additionalProperties: false } }
  ]

  unless config[:read_only]
    tools.concat([
      { name: 'fs_write', description: 'Create or overwrite a UTF-8 file inside the confined host root.',
        inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: %w[path content], additionalProperties: false } },
      { name: 'fs_delete', description: 'Delete a file or directory inside the confined host root.',
        inputSchema: { type: 'object', properties: { path: { type: 'string' }, recursive: { type: 'boolean' } }, required: ['path'], additionalProperties: false } },
      { name: 'cpanel_uapi', description: 'Invoke cPanel UAPI directly (domains, SSL, databases, email, cron).',
        inputSchema: { type: 'object', properties: { module: { type: 'string' }, func: { type: 'string' }, args: { type: 'object' } }, required: %w[module func], additionalProperties: false } }
    ])
  end

  unless config[:read_only] || config[:no_shell]
    tools << { name: 'shell_exec', description: 'Execute a shell command in the confined host root with timeout and output limits.',
               inputSchema: { type: 'object', properties: { command: { type: 'string' }, cwd: { type: 'string' }, timeoutMs: { type: 'number' } }, required: ['command'], additionalProperties: false } }
  end

  tools
end

def run_host_info(config)
  disk = 'unavailable'
  begin
    out, status = Open3.capture2('df', '-h', config[:home])
    disk = out.strip if status.success?
  rescue StandardError
    nil
  end
  mode = config[:read_only] ? 'read-only' : (config[:no_shell] ? 'no-shell' : 'full')
  {
    hostname: Socket.gethostname,
    platform: RbConfig::CONFIG['host_os'],
    arch: RbConfig::CONFIG['host_cpu'],
    runtime: "ruby #{RUBY_VERSION}",
    home: config[:home],
    mode: mode,
    disk: disk
  }
end

def run_fs_list(config, rel_path = '.')
  real_root, target = resolve_confined_path(config[:home], rel_path)
  raise 'Target path is not a directory.' unless File.directory?(target)

  entries = Dir.children(target).sort.map do |name|
    full = File.join(target, name)
    st = File.lstat(full)
    type = st.directory? ? 'dir' : (st.symlink? ? 'symlink' : 'file')
    { name: name, type: type, size: st.size, mtime: st.mtime.utc.iso8601 }
  rescue StandardError
    { name: name, type: 'file', size: 0, mtime: nil }
  end
  { path: relative_to(real_root, target), entries: entries }
end

def run_fs_read(config, rel_path)
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?

  real_root, target = resolve_confined_path(config[:home], rel_path)
  raise 'Target path is not a regular file.' unless File.file?(target)
  size = File.size(target)
  raise "File exceeds #{MAX_READ_BYTES} byte read limit." if size > MAX_READ_BYTES

  { path: relative_to(real_root, target), size: size, content: File.read(target, encoding: 'UTF-8') }
end

def run_fs_write(config, rel_path, content)
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?
  raise 'Missing required "content" string.' unless content.is_a?(String)
  raise 'Content exceeds 1 MB write limit.' if content.bytesize > MAX_BODY_BYTES

  real_root, target = resolve_confined_path(config[:home], rel_path)
  FileUtils.mkdir_p(File.dirname(target))
  File.binwrite(target, content)
  { ok: true, path: relative_to(real_root, target), bytesWritten: content.bytesize }
end

def run_fs_delete(config, rel_path, recursive = false)
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?

  real_root, target = resolve_confined_path(config[:home], rel_path)
  raise 'Refusing to delete the configured host root directory.' if target == real_root
  raise 'Path does not exist.' unless File.exist?(target) || File.symlink?(target)

  if File.directory?(target) && !File.symlink?(target)
    recursive ? FileUtils.rm_rf(target) : Dir.rmdir(target)
  else
    File.delete(target)
  end
  { ok: true, deleted: relative_to(real_root, target) }
end

def run_cpanel_uapi(config, module_name, func_name, args_obj = {})
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Invalid cPanel UAPI module name.' unless module_name.is_a?(String) && module_name.match?(/\A[A-Za-z0-9_]+\z/)
  raise 'Invalid cPanel UAPI function name.' unless func_name.is_a?(String) && func_name.match?(/\A[A-Za-z0-9_]+\z/)

  uapi_bin = File.exist?('/usr/bin/uapi') ? '/usr/bin/uapi' : 'uapi'
  argv = [uapi_bin, '--output=json', module_name, func_name]
  if args_obj.is_a?(Hash)
    args_obj.each do |k, v|
      raise "Invalid UAPI parameter key: #{k}" unless k.to_s.match?(/\A[A-Za-z0-9_.-]+\z/)

      argv << "#{k}=#{v}"
    end
  end
  stdout, stderr, status = Open3.capture3(*argv, chdir: config[:home])
  parsed = begin
    JSON.parse(stdout)
  rescue StandardError
    stdout[0, MAX_SHELL_OUTPUT]
  end
  res = { ok: status.success?, result: parsed }
  res[:stderr] = stderr.strip[0, MAX_SHELL_OUTPUT] unless stderr.strip.empty?
  res
end

def run_shell_exec(config, command, rel_cwd = '.', timeout_ms = 30_000)
  raise 'shell_exec is disabled in the current mode.' if config[:read_only] || config[:no_shell]
  raise 'Missing required "command" string.' unless command.is_a?(String) && !command.strip.empty?
  raise 'Command exceeds 4000 character limit.' if command.length > 4000

  _, cwd = resolve_confined_path(config[:home], rel_cwd || '.')
  clamped_sec = [[timeout_ms.to_i, 1000].max, 60_000].min / 1000.0
  env = ENV.to_h.merge('HOME' => config[:home])
  stdout = ''
  stderr = ''
  status = nil
  timed_out = false
  begin
    Timeout.timeout(clamped_sec) do
      stdout, stderr, status = Open3.capture3(env, '/bin/sh', '-c', command, chdir: cwd)
    end
  rescue Timeout::Error
    timed_out = true
  end
  {
    ok: !timed_out && status&.success? == true,
    exitCode: status&.exitstatus,
    timedOut: timed_out,
    truncated: stdout.length > MAX_SHELL_OUTPUT || stderr.length > MAX_SHELL_OUTPUT,
    stdout: stdout[0, MAX_SHELL_OUTPUT],
    stderr: stderr[0, MAX_SHELL_OUTPUT]
  }
end

def execute_tool(config, name, args)
  case name
  when 'host_info' then run_host_info(config)
  when 'fs_list' then run_fs_list(config, args['path'] || '.')
  when 'fs_read' then run_fs_read(config, args['path'])
  when 'fs_write' then run_fs_write(config, args['path'], args['content'])
  when 'fs_delete' then run_fs_delete(config, args['path'], args['recursive'] == true)
  when 'cpanel_uapi' then run_cpanel_uapi(config, args['module'], args['func'], args['args'])
  when 'shell_exec' then run_shell_exec(config, args['command'], args['cwd'] || '.', args['timeoutMs'] || 30_000)
  else raise "Unknown tool: #{name}"
  end
end

def handle_mcp_rpc(config, payload)
  unless payload.is_a?(Hash) && payload['jsonrpc'] == '2.0'
    return { jsonrpc: '2.0', id: nil, error: { code: -32_600, message: 'Invalid JSON-RPC 2.0 request.' } }
  end

  id = payload['id']
  method = payload['method']
  params = payload['params'].is_a?(Hash) ? payload['params'] : {}

  case method
  when 'initialize'
    { jsonrpc: '2.0', id: id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'fik-host', version: VERSION } } }
  when 'notifications/initialized'
    nil
  when 'ping'
    { jsonrpc: '2.0', id: id, result: {} }
  when 'tools/list'
    { jsonrpc: '2.0', id: id, result: { tools: tool_definitions(config) } }
  when 'tools/call'
    args = params['arguments'].is_a?(Hash) ? params['arguments'] : {}
    result = execute_tool(config, params['name'].to_s, args)
    { jsonrpc: '2.0', id: id, result: { content: [{ type: 'text', text: JSON.pretty_generate(result) }] } }
  else
    { jsonrpc: '2.0', id: id, error: { code: -32_601, message: "Method not found: #{method}" } }
  end
rescue StandardError => e
  { jsonrpc: '2.0', id: id, result: { isError: true, content: [{ type: 'text', text: e.message }] } }
end

def send_json(res, status, data)
  res.status = status
  res['Content-Type'] = 'application/json; charset=utf-8'
  res['X-Content-Type-Options'] = 'nosniff'
  res['Cache-Control'] = 'no-store'
  res.body = JSON.pretty_generate(data)
end

def read_json_body(req)
  raw = req.body.to_s
  raise 'Request body exceeds 1 MB limit.' if raw.bytesize > MAX_BODY_BYTES
  return {} if raw.strip.empty?

  data = JSON.parse(raw)
  raise 'JSON body must be an object.' unless data.is_a?(Hash)

  data
end

def which(cmd)
  ENV.fetch('PATH', '').split(File::PATH_SEPARATOR).each do |dir|
    exe = File.join(dir, cmd)
    return exe if File.executable?(exe) && !File.directory?(exe)
  end
  nil
end

def download_binary(url, dest)
  errors = []
  [
    ['curl', '-fL', '--show-error', '--connect-timeout', '20', '--retry', '2', url, '-o', dest],
    ['wget', '-q', '--timeout=20', '--tries=2', '-O', dest, url]
  ].each do |cmd|
    next unless which(cmd[0])

    _, stderr, status = Open3.capture3(*cmd)
    return if status.success?

    errors << "#{cmd[0]}: #{stderr.strip}"
    File.delete(dest) if File.exist?(dest)
  end
  raise "Failed to download cloudflared.\n" + errors.map { |e| "  - #{e}" }.join("\n") +
        "\nPlace it manually at #{File.join(BIN_DIR, 'cloudflared')} and chmod +x it, or run \"start fik --no-tunnel\"."
end

def resolve_cloudflared
  on_path = which('cloudflared')
  return on_path if on_path

  [File.join(BIN_DIR, 'cloudflared'), File.join(Dir.home, '.local', 'bin', 'cloudflared'), '/usr/local/bin/cloudflared'].each do |bin|
    return bin if File.exist?(bin)
  end

  host_os = RbConfig::CONFIG['host_os'].downcase
  cpu = RbConfig::CONFIG['host_cpu'].downcase
  asset =
    if host_os.include?('linux') && cpu.match?(/x86_64|amd64/) then 'cloudflared-linux-amd64'
    elsif host_os.include?('linux') && cpu.match?(/aarch64|arm64/) then 'cloudflared-linux-arm64'
    elsif host_os.include?('darwin') && cpu.match?(/arm64|aarch64/) then 'cloudflared-darwin-arm64.tgz'
    elsif host_os.include?('darwin') && cpu.match?(/x86_64|amd64/) then 'cloudflared-darwin-amd64.tgz'
    else raise "Unsupported platform (#{host_os}/#{cpu}). Install cloudflared manually."
    end

  ensure_dirs
  local_bin = File.join(BIN_DIR, 'cloudflared')
  url = "https://github.com/cloudflare/cloudflared/releases/latest/download/#{asset}"
  puts '[fik] cloudflared not found. Downloading binary (~40 MB) to ~/.fik/bin/...'
  if asset.end_with?('.tgz')
    tgz = File.join(BIN_DIR, "#{asset}.tmp")
    download_binary(url, tgz)
    system('tar', '-xzf', tgz, '-C', BIN_DIR) || raise('Failed to extract cloudflared archive.')
    File.delete(tgz) if File.exist?(tgz)
  else
    tmp = "#{local_bin}.tmp"
    download_binary(url, tmp)
    size = File.size(tmp)
    if size < 1024 * 1024
      File.delete(tmp)
      raise "Downloaded cloudflared file is unexpectedly small (#{size} bytes)."
    end
    File.chmod(0o755, tmp)
    File.rename(tmp, local_bin)
  end
  File.chmod(0o755, local_bin)
  local_bin
end

def read_log_tail(path, lines = 8)
  return '' unless File.exist?(path)

  content = File.read(path).strip
  return '' if content.empty?

  content.lines.last(lines).join
rescue StandardError
  ''
end

def start_tunnel(cf_bin, local_port)
  # Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
  # hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
  File.open(TUNNEL_LOG_FILE, 'w') { |f| f.chmod(0o600) }
  pid = spawn(cf_bin, 'tunnel', '--no-autoupdate', '--url', "http://127.0.0.1:#{local_port}",
              in: '/dev/null', out: [TUNNEL_LOG_FILE, 'a'], err: %i[child out], pgroup: true)
  Process.detach(pid)

  deadline = Time.now + 40
  tunnel_url = nil
  url_seen_at = nil

  while Time.now < deadline
    text = File.exist?(TUNNEL_LOG_FILE) ? File.read(TUNNEL_LOG_FILE) : ''
    if tunnel_url.nil? && text =~ %r{https://[a-z0-9-]+\.trycloudflare\.com}i
      tunnel_url = Regexp.last_match(0)
      url_seen_at = Time.now
    end

    if tunnel_url && text =~ /Registered tunnel connection/i
      unless process_alive?(pid)
        tail = read_log_tail(TUNNEL_LOG_FILE)
        raise "cloudflared exited right after connecting.#{tail.empty? ? '' : "\n#{tail}"}"
      end
      return [tunnel_url, pid]
    end

    unless process_alive?(pid)
      tail = read_log_tail(TUNNEL_LOG_FILE)
      raise "cloudflared exited early. Check ~/.fik/tunnel.log#{tail.empty? ? '' : "\n#{tail}"}"
    end

    return [tunnel_url, pid] if tunnel_url && (Time.now - url_seen_at) >= 15

    sleep 0.15
  end

  kill_pid(pid)
  tail = read_log_tail(TUNNEL_LOG_FILE)
  raise "Timed out waiting for Cloudflare tunnel URL. Check ~/.fik/tunnel.log#{tail.empty? ? '' : "\n#{tail}"}"
end

def print_banner(state)
  border = '-' * 68
  cfg = {
    mcpServers: {
      'fik-host' => {
        type: 'http',
        url: state['mcpUrl'],
        headers: { 'Authorization' => "Bearer #{state['apiKey']}" }
      }
    }
  }
  puts ''
  puts border
  puts 'fik is live. Paste this into your AI agent to install the MCP:'
  puts border
  puts "MCP URL:  #{state['mcpUrl']}"
  puts "API URL:  #{state['apiUrl']}"
  puts "API Key:  #{state['apiKey']}"
  puts "Header:   Authorization: Bearer #{state['apiKey']}"
  puts "Mode:     #{state['mode']}  |  Root: #{state['home']}"
  puts ''
  puts 'Agent Config (JSON):'
  puts JSON.pretty_generate(cfg)
  puts border
  puts 'Link expired? Just run `start fik` again for a new key & tunnel.'
  puts 'Stop anytime with: fik stop   |   Check status with: fik status'
  puts ''
end

def parse_args(argv)
  command = 'start'
  flags = { read_only: false, no_shell: false, no_tunnel: false, show_key: false, port: 0, home: Dir.home, key: '' }
  i = 0
  while i < argv.length
    tok = argv[i]
    case tok
    when 'start', 'stop', 'status', 'restart', 'uninstall', 'help', 'serve', 'version' then command = tok
    when 'fik' then nil
    when '--read-only' then flags[:read_only] = true
    when '--no-shell' then flags[:no_shell] = true
    when '--no-tunnel' then flags[:no_tunnel] = true
    when '--show-key' then flags[:show_key] = true
    when '--port'
      i += 1
      p = Integer(argv[i])
      raise 'Invalid --port value. Use 0-65535.' if p.negative? || p > 65_535

      flags[:port] = p
    when '--home'
      i += 1
      flags[:home] = File.expand_path(argv[i])
    when '--key'
      i += 1
      flags[:key] = argv[i]
    when '-h', '--help' then command = 'help'
    when '-v', '--version' then command = 'version'
    else raise "Unknown argument: #{tok}. Run \"fik help\" for usage."
    end
    i += 1
  end
  [command, flags]
end

def run_serve(flags)
  api_key = flags[:key].empty? ? "fik_#{SecureRandom.urlsafe_base64(24)}" : flags[:key]
  config = { api_key: api_key, read_only: flags[:read_only], no_shell: flags[:no_shell], home: flags[:home] }
  server = WEBrick::HTTPServer.new(
    BindAddress: '127.0.0.1',
    Port: flags[:port],
    Logger: WEBrick::Log.new(File::NULL),
    AccessLog: []
  )
  server.mount_proc('/') do |req, res|
    if req.path == '/health' && req.request_method == 'GET'
      send_json(res, 200, { ok: true, service: 'fik' })
      next
    end
    unless verify_bearer(req, config[:api_key])
      send_json(res, 401, { error: 'Unauthorized. Provide Authorization: Bearer <api_key>.' })
      next
    end
    begin
      case [req.request_method, req.path]
      when ['GET', '/mcp']
        send_json(res, 200, { name: 'fik-host', version: VERSION, transport: 'streamable-http', tools: tool_definitions(config).map { |t| t[:name] } })
      when ['POST', '/mcp']
        reply = handle_mcp_rpc(config, read_json_body(req))
        if reply.nil?
          res.status = 204
          res.body = ''
        else
          send_json(res, 200, reply)
        end
      when ['GET', '/api/v1/host/info'] then send_json(res, 200, run_host_info(config))
      when ['GET', '/api/v1/fs/list'] then send_json(res, 200, run_fs_list(config, req.query['path'] || '.'))
      when ['GET', '/api/v1/fs/read'] then send_json(res, 200, run_fs_read(config, req.query['path']))
      when ['POST', '/api/v1/fs/write']
        body = read_json_body(req)
        send_json(res, 200, run_fs_write(config, body['path'], body['content']))
      when ['DELETE', '/api/v1/fs/delete']
        body = read_json_body(req)
        send_json(res, 200, run_fs_delete(config, body['path'] || req.query['path'], body['recursive'] == true))
      when ['POST', '/api/v1/cpanel/uapi']
        body = read_json_body(req)
        send_json(res, 200, run_cpanel_uapi(config, body['module'], body['func'], body['args']))
      when ['POST', '/api/v1/shell/exec']
        body = read_json_body(req)
        send_json(res, 200, run_shell_exec(config, body['command'], body['cwd'] || '.', body['timeoutMs'] || 30_000))
      else
        send_json(res, 404, { error: 'Not found.' })
      end
    rescue StandardError => e
      send_json(res, 400, { error: e.message })
    end
  end
  actual_port = server.config[:Port]
  $stdout.puts JSON.generate(ready: true, port: actual_port, pid: Process.pid)
  $stdout.flush
  trap('HUP', 'IGNORE')
  trap('TERM') { server.shutdown }
  trap('INT') { server.shutdown }
  server.start
end

def run_start(flags)
  ensure_dirs
  puts '[fik] Stopped previous session.' if stop_existing_session

  api_key = "fik_#{SecureRandom.urlsafe_base64(24)}"
  mode = flags[:read_only] ? 'read-only' : (flags[:no_shell] ? 'no-shell' : 'full')
  args = [RbConfig.ruby, File.expand_path(__FILE__), 'serve', '--port', flags[:port].to_s, '--home', flags[:home], '--key', api_key]
  args << '--read-only' if flags[:read_only]
  args << '--no-shell' if flags[:no_shell]

  File.open(SERVER_LOG_FILE, 'w') { |f| f.chmod(0o600) }
  server_pid = spawn(*args, in: '/dev/null', out: [SERVER_LOG_FILE, 'w'], err: [LOG_FILE, 'a'], pgroup: true)
  Process.detach(server_pid)

  info = nil
  deadline = Time.now + 10
  while Time.now < deadline
    text = File.exist?(SERVER_LOG_FILE) ? File.read(SERVER_LOG_FILE) : ''
    if (nl = text.index("\n"))
      info = JSON.parse(text[0...nl])
      break
    end
    unless process_alive?(server_pid)
      tail = read_log_tail(LOG_FILE)
      raise "Server exited early. Check ~/.fik/fik.log#{tail.empty? ? '' : "\n#{tail}"}"
    end
    sleep 0.05
  end
  if info.nil?
    kill_pid(server_pid)
    raise 'Timed out starting local fik API/MCP server.'
  end
  puts "[fik] Local API + MCP server running on http://127.0.0.1:#{info['port']}"

  tunnel_url = "http://127.0.0.1:#{info['port']}"
  tunnel_pid = nil
  unless flags[:no_tunnel]
    begin
      cf_bin = resolve_cloudflared
      puts '[fik] Opening temporary Cloudflare quick tunnel...'
      tunnel_url, tunnel_pid = start_tunnel(cf_bin, info['port'])
    rescue StandardError
      kill_pid(info['pid'])
      raise
    end
  end

  state = {
    'version' => VERSION,
    'runtime' => 'ruby',
    'serverPid' => info['pid'],
    'tunnelPid' => tunnel_pid,
    'port' => info['port'],
    'home' => flags[:home],
    'mode' => mode,
    'tunnelUrl' => tunnel_url,
    'mcpUrl' => "#{tunnel_url}/mcp",
    'apiUrl' => "#{tunnel_url}/api/v1",
    'apiKey' => api_key,
    'startedAt' => Time.now.utc.iso8601
  }
  write_state(state)
  print_banner(state)
end

def remove_if_matches(path, marker)
  return false unless File.exist?(path)
  return false if marker && !File.read(path).include?(marker)

  File.delete(path)
  true
rescue StandardError
  false
end

def run_uninstall
  puts '[fik] Stopped running server and tunnel.' if stop_existing_session
  bin_dir = File.join(Dir.home, '.local', 'bin')
  if File.exist?(FIK_DIR)
    FileUtils.rm_rf(FIK_DIR)
    puts "[fik] Removed #{FIK_DIR}"
  end
  puts "[fik] Removed #{File.join(bin_dir, 'start')}" if remove_if_matches(File.join(bin_dir, 'start'), '# fik-start-shim')
  puts "[fik] Removed #{File.join(bin_dir, 'uninstall')}" if remove_if_matches(File.join(bin_dir, 'uninstall'), '# fik-uninstall-shim')
  puts "[fik] Removed #{File.join(bin_dir, 'fik')}" if remove_if_matches(File.join(bin_dir, 'fik'), nil)
  puts '[fik] Uninstalled cleanly.'
end

def print_help
  puts <<~HELP
    fik v#{VERSION} (ruby) - Instant MCP + REST API bridge for your web host
    Repo: #{REPO_URL}

    Usage:
      start fik [options]     Start (or restart with new key & tunnel)
      fik start [options]     Same as "start fik"
      fik restart [options]   Rotate API key and open a fresh tunnel
      fik stop                Stop running server and tunnel
      fik status [--show-key] Check active tunnel status
      uninstall fik           Stop fik and remove CLI files and state
      fik uninstall           Same as "uninstall fik"
      fik version             Print version
  HELP
end

begin
  cmd, flags = parse_args(ARGV)
  case cmd
  when 'version' then puts "fik v#{VERSION} (ruby)"
  when 'help' then print_help
  when 'serve' then run_serve(flags)
  when 'stop' then puts(stop_existing_session ? '[fik] Stopped running server and tunnel.' : '[fik] No active session found.')
  when 'uninstall' then run_uninstall
  when 'status'
    state = read_state
    if state.nil? || !process_alive?(state['serverPid'])
      puts '[fik] Not running. Run "start fik" to spin up a new API + MCP tunnel.'
      exit 1
    end
    t_pid = state['tunnelPid']
    t_status = process_alive?(t_pid) ? 'active' : (t_pid ? 'down (run "start fik" to renew)' : 'local-only')
    puts "[fik] Running (mode: #{state['mode']}, root: #{state['home']})"
    puts "      MCP URL: #{state['mcpUrl']}"
    puts "      API URL: #{state['apiUrl']}"
    puts "      Tunnel:  #{t_status}"
    puts "      Started: #{state['startedAt']}"
    puts(flags[:show_key] ? "      API Key: #{state['apiKey']}" : '      API Key: (hidden — pass --show-key to display)')
  else
    run_start(flags)
  end
rescue StandardError => e
  warn "[fik] Error: #{e.message}"
  exit 1
end
