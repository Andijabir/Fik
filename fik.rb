#!/usr/bin/env ruby
# frozen_string_literal: true
# fik v1.1.0 - Zero-dependency MCP + REST API host bridge over Cloudflare Quick Tunnel.
# Requires Ruby 2.7+ (standard library only). Designed for cPanel, Plesk, DirectAdmin, and Linux/macOS shells.

require 'digest'
require 'fileutils'
require 'json'
require 'net/http'
require 'open3'
require 'openssl'
require 'rbconfig'
require 'securerandom'
require 'socket'
require 'time'
require 'timeout'
require 'tmpdir'
require 'uri'
require 'webrick'

VERSION = '1.1.0'
REPO_URL = 'https://github.com/Andijabir/Fik'
FIK_DIR = File.join(Dir.home, '.fik')
BIN_DIR = File.join(FIK_DIR, 'bin')
STATE_FILE = File.join(FIK_DIR, 'state.json')
LOG_FILE = File.join(FIK_DIR, 'fik.log')
SERVER_LOG_FILE = File.join(FIK_DIR, 'server.log')
TUNNEL_LOG_FILE = File.join(FIK_DIR, 'tunnel.log')
BG_LOG_FILE = File.join(FIK_DIR, 'bg.log')
AUDIT_LOG_FILE = File.join(FIK_DIR, 'audit.log')
BG_STATUS_FILE = File.join(FIK_DIR, 'bg-status.json')
BG_SESSION_NAME = 'fik-session'
MAX_BODY_BYTES = 1024 * 1024
MAX_READ_BYTES = 512 * 1024
MAX_SHELL_OUTPUT = 128 * 1024
MAX_SEARCH_FILES = 2000
SKIP_SEARCH_DIRS = %w[node_modules .git .hg .svn].freeze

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

def stop_background_session(state)
  mode = state['backgroundMode']
  return unless mode

  session = (state['sessionName'] || BG_SESSION_NAME).to_s
  if mode == 'tmux'
    pid = spawn('tmux', 'kill-session', '-t', session, in: '/dev/null', out: '/dev/null', err: '/dev/null')
    Process.detach(pid)
  elsif mode == 'screen'
    pid = spawn('screen', '-S', session, '-X', 'quit', in: '/dev/null', out: '/dev/null', err: '/dev/null')
    Process.detach(pid)
  end
rescue StandardError
  nil
end

def stop_existing_session
  state = read_state
  return false unless state

  had_live = process_alive?(state['tunnelPid']) || process_alive?(state['serverPid']) || process_alive?(state['workerPid'])
  kill_pid(state['workerPid'])
  kill_pid(state['tunnelPid'])
  kill_pid(state['serverPid'])
  stop_background_session(state)
  File.delete(STATE_FILE) if File.exist?(STATE_FILE)
  File.delete(BG_STATUS_FILE) if File.exist?(BG_STATUS_FILE)
  had_live
end

def sha256_bin(value)
  Digest::SHA256.digest(value.to_s)
end

def sha256_hex(value)
  Digest::SHA256.hexdigest(value.to_s)
end

def generate_api_key
  "fik_#{SecureRandom.hex(18)}"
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
  until File.exist?(probe) || File.symlink?(probe)
    parent = File.dirname(probe)
    break if parent == probe

    probe = parent
  end

  if File.exist?(probe) || File.symlink?(probe)
    if File.symlink?(probe) && !File.exist?(probe)
      raise 'Symlink target cannot be verified inside the configured host root directory.'
    end

    begin
      real_probe = File.realpath(probe)
    rescue Errno::ENOENT, Errno::ELOOP
      raise 'Symlink target cannot be verified inside the configured host root directory.'
    end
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
    { name: 'log_tail', description: 'Read the last N lines (default 50, max 500) of a confined file or shortcut (fik, tunnel, server).',
      inputSchema: { type: 'object', properties: { path: { type: 'string' }, lines: { type: 'number' } }, additionalProperties: false } },
    { name: 'proc_list', description: 'List running processes owned by the current host user (ps -u).',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
    { name: 'cron_list', description: 'List crontab entries for the current host user (crontab -l).',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
    { name: 'fs_list', description: 'List files and directories inside the confined host root.',
      inputSchema: { type: 'object', properties: { path: { type: 'string', description: 'Relative path from host root (defaults to ".")' } }, additionalProperties: false } },
    { name: 'fs_search', description: 'Search filenames and optional text content inside the confined host root.',
      inputSchema: { type: 'object', properties: { query: { type: 'string' }, path: { type: 'string' }, content: { type: 'boolean' }, maxResults: { type: 'number' } }, required: ['query'], additionalProperties: false } },
    { name: 'fs_read', description: 'Read a UTF-8 file inside the confined host root (capped at 512 KB).',
      inputSchema: { type: 'object', properties: { path: { type: 'string', description: 'Relative file path from host root' } }, required: ['path'], additionalProperties: false } }
  ]

  unless config[:read_only]
    tools.concat([
      { name: 'fs_write', description: 'Create or overwrite a UTF-8 file inside the confined host root.',
        inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: %w[path content], additionalProperties: false } },
      { name: 'fs_patch', description: 'Apply an exact find-and-replace edit in a confined UTF-8 file.',
        inputSchema: { type: 'object', properties: { path: { type: 'string' }, search: { type: 'string' }, replace: { type: 'string' }, replaceAll: { type: 'boolean' } }, required: %w[path search replace], additionalProperties: false } },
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

def run_fs_search(config, query, rel_path = '.', search_content = false, max_results = 50)
  raise 'Missing required "query" string.' unless query.is_a?(String) && !query.strip.empty?

  needle = query.downcase
  limit = [[max_results.to_i, 1].max, 200].min
  limit = 50 if max_results.nil? || max_results.to_s.strip.empty?
  real_root, target = resolve_confined_path(config[:home], rel_path || '.')
  raise 'Search target path is not a directory.' unless File.directory?(target)

  matches = []
  scanned = 0
  truncated = false
  stack = [target]
  while !stack.empty? && matches.length < limit && scanned < MAX_SEARCH_FILES
    dir = stack.pop
    entries = begin
      Dir.children(dir).sort
    rescue StandardError
      next
    end
    entries.each do |name|
      if matches.length >= limit || scanned >= MAX_SEARCH_FILES
        truncated = true
        break
      end
      full = File.join(dir, name)
      next if File.symlink?(full)

      if File.directory?(full)
        stack << full unless SKIP_SEARCH_DIRS.include?(name)
        next
      end
      next unless File.file?(full)

      scanned += 1
      name_hit = name.downcase.include?(needle)
      content_hit = nil
      if search_content
        begin
          if File.size(full) <= MAX_READ_BYTES
            raw = File.binread(full)
            unless raw[0, 1024].to_s.include?("\0")
              raw.force_encoding('UTF-8').scrub.each_line.with_index(1) do |line, idx|
                if line.downcase.include?(needle)
                  content_hit = { line: idx, snippet: line.chomp[0, 200] }
                  break
                end
              end
            end
          end
        rescue StandardError
          nil
        end
      end
      next unless name_hit || content_hit

      item = { path: relative_to(real_root, full), matchType: (name_hit && content_hit) ? 'both' : (name_hit ? 'name' : 'content') }
      item.merge!(content_hit) if content_hit
      matches << item
    end
  end
  truncated = true if !stack.empty? && scanned >= MAX_SEARCH_FILES
  { query: query, path: relative_to(real_root, target), contentSearch: search_content == true, matches: matches, scanned: scanned, truncated: truncated }
end

def run_fs_patch(config, rel_path, search, replace, replace_all = false)
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?
  raise 'Missing required non-empty "search" string.' unless search.is_a?(String) && !search.empty?
  raise 'Missing required "replace" string.' unless replace.is_a?(String)

  real_root, target = resolve_confined_path(config[:home], rel_path)
  raise 'Target path is not a regular file.' unless File.file?(target)
  raise 'File exceeds 1 MB patch limit.' if File.size(target) > MAX_BODY_BYTES

  original = File.read(target, encoding: 'UTF-8')
  count = original.scan(search).length
  raise 'Search text was not found in target file.' if count.zero?
  raise "Search text matched #{count} times. Provide more context or pass replaceAll: true." if count > 1 && !replace_all

  updated = replace_all ? original.gsub(search) { replace } : original.sub(search) { replace }
  raise 'Patched file exceeds 1 MB size limit.' if updated.bytesize > MAX_BODY_BYTES

  File.binwrite(target, updated)
  { ok: true, path: relative_to(real_root, target), replacements: replace_all ? count : 1 }
end

def run_log_tail(config, source_path = 'tunnel', lines = 50)
  count = [[lines.to_i, 1].max, 500].min
  count = 50 if lines.nil? || lines.to_s.strip.empty?
  shortcuts = { 'fik' => LOG_FILE, 'tunnel' => TUNNEL_LOG_FILE, 'server' => SERVER_LOG_FILE }
  key = source_path.is_a?(String) && !source_path.strip.empty? ? source_path.strip : 'tunnel'
  if shortcuts.key?(key)
    target = shortcuts[key]
    label = key
    return { source: label, lines: count, exists: false, content: '' } unless File.exist?(target)
  else
    real_root, target = resolve_confined_path(config[:home], key)
    label = relative_to(real_root, target)
    raise 'Target path is not a regular file.' unless File.file?(target)
  end
  size = File.size(target)
  start = [0, size - 256 * 1024].max
  chunk = File.open(target, 'rb') do |f|
    f.seek(start)
    f.read
  end.to_s
  all_lines = chunk.force_encoding('UTF-8').scrub.lines.map(&:chomp)
  { source: label, lines: count, exists: true, content: all_lines.last(count).join("\n") }
end

def run_proc_list
  user = ENV['USER'].to_s
  user = Etc.getpwuid(Process.uid).name if user.empty? && defined?(Etc)
  argv = user.empty? ? ['ps', '-o', 'pid=,pcpu=,pmem=,args='] : ['ps', '-u', user, '-o', 'pid=,pcpu=,pmem=,args=']
  stdout, = Open3.capture2(*argv)
  processes = stdout.lines.map(&:strip).reject(&:empty?).first(200).map do |line|
    if (m = line.match(/\A(\d+)\s+(\S+)\s+(\S+)\s+(.*)\z/))
      { pid: m[1].to_i, cpu: m[2], mem: m[3], command: m[4][0, 300] }
    else
      { pid: nil, cpu: '', mem: '', command: line[0, 300] }
    end
  end
  { user: user.empty? ? 'current' : user, count: processes.length, processes: processes }
rescue StandardError
  { user: 'current', count: 0, processes: [] }
end

def run_cron_list
  return { entries: [], note: 'crontab command is not available on this host.' } unless which('crontab')

  stdout, stderr, status = Open3.capture3('crontab', '-l')
  unless status.success?
    return { entries: [], note: 'No crontab configured for this user.' } if stderr.match?(/no crontab/i)

    raise(stderr.strip.empty? ? 'crontab failed' : stderr.strip)
  end
  { entries: stdout.lines.map(&:rstrip).reject { |l| l.strip.empty? }, note: nil }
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
  when 'log_tail' then run_log_tail(config, args['path'] || 'tunnel', args['lines'] || 50)
  when 'proc_list' then run_proc_list
  when 'cron_list' then run_cron_list
  when 'fs_list' then run_fs_list(config, args['path'] || '.')
  when 'fs_search' then run_fs_search(config, args['query'], args['path'] || '.', args['content'] == true, args['maxResults'] || 50)
  when 'fs_read' then run_fs_read(config, args['path'])
  when 'fs_write' then run_fs_write(config, args['path'], args['content'])
  when 'fs_patch' then run_fs_patch(config, args['path'], args['search'], args['replace'], args['replaceAll'] == true)
  when 'fs_delete' then run_fs_delete(config, args['path'], args['recursive'] == true)
  when 'cpanel_uapi' then run_cpanel_uapi(config, args['module'], args['func'], args['args'])
  when 'shell_exec' then run_shell_exec(config, args['command'], args['cwd'] || '.', args['timeoutMs'] || 30_000)
  else raise "Unknown tool: #{name}"
  end
end

SUPPORTED_MCP_VERSIONS = %w[2026-07-28 2025-11-25 2025-06-18 2025-03-26].freeze

def handle_mcp_rpc(config, payload)
  unless payload.is_a?(Hash) && payload['jsonrpc'] == '2.0'
    return { jsonrpc: '2.0', id: nil, error: { code: -32_600, message: 'Invalid JSON-RPC 2.0 request.' } }
  end

  id = payload['id']
  method = payload['method']
  params = payload['params'].is_a?(Hash) ? payload['params'] : {}

  case method
  when 'server/discover'
    {
      jsonrpc: '2.0',
      id: id,
      result: {
        resultType: 'complete',
        supportedVersions: SUPPORTED_MCP_VERSIONS,
        capabilities: { tools: {} },
        _meta: { 'io.modelcontextprotocol/serverInfo' => { name: 'fik-host', version: VERSION } },
        ttlMs: 3_600_000,
        cacheScope: 'private'
      }
    }
  when 'initialize'
    req_ver = params['protocolVersion'].is_a?(String) ? params['protocolVersion'] : ''
    negotiated = SUPPORTED_MCP_VERSIONS.include?(req_ver) ? req_ver : '2025-03-26'
    { jsonrpc: '2.0', id: id, result: { protocolVersion: negotiated, capabilities: { tools: {} }, serverInfo: { name: 'fik-host', version: VERSION } } }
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
    ['curl', '-4', '-fL', '--show-error', '--connect-timeout', '15', '--retry', '2', url, '-o', dest],
    ['curl', '-fL', '--show-error', '--connect-timeout', '15', '--retry', '1', url, '-o', dest],
    ['wget', '-q', '--timeout=20', '--tries=2', '-O', dest, url]
  ].each do |cmd|
    next unless which(cmd[0])

    _, stderr, status = Open3.capture3(*cmd)
    return if status.success?

    errors << "#{cmd[0]}#{cmd.include?('-4') ? ' -4' : ''}: #{stderr.strip}"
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
    begin
      download_binary(url, tgz)
      Dir.mktmpdir('.extract-', BIN_DIR) do |extract_dir|
        list_out, _, status = Open3.capture3('tar', '-tvzf', tgz)
        raise 'Failed to inspect cloudflared archive.' unless status.success?

        entry = list_out.lines.map(&:strip).find do |line|
          next false unless line.start_with?('-')

          name = line.split.last.to_s
          parts = name.split('/')
          !name.start_with?('/') && !parts.include?('..') && File.basename(name) == 'cloudflared'
        end
        raise 'cloudflared binary not found in downloaded archive.' unless entry

        entry_name = entry.split.last
        system('tar', '-xzf', tgz, '-C', extract_dir, '--', entry_name) || raise('Failed to extract cloudflared archive.')
        extracted = File.join(extract_dir, *entry_name.split('/'))
        st = File.lstat(extracted)
        raise 'Extracted cloudflared entry is not a regular file.' unless st.file? && !st.symlink?
        raise "Extracted cloudflared binary has unexpected size (#{st.size} bytes)." if st.size < 1024 * 1024 || st.size > 200 * 1024 * 1024

        File.chmod(0o755, extracted)
        File.rename(extracted, local_bin)
      end
    ensure
      File.delete(tgz) if File.exist?(tgz)
    end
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

def probe_url_status(url, timeout_sec = 6, bearer_token = '')
  last_err = ''
  if which('curl')
    args = ['curl', '-4', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '4', '--max-time', timeout_sec.to_s]
    opts = {}
    unless bearer_token.to_s.empty?
      args << '-K' << '-'
      safe = bearer_token.to_s.gsub(/[\r\n"\\]/, '')
      opts[:stdin_data] = "header = \"Authorization: Bearer #{safe}\"\n"
    end
    args << url
    stdout, stderr, = Open3.capture3(*args, **opts)
    code_str = stdout.to_s.strip
    return { ok: code_str == '200', status: code_str.to_i, via: 'curl -4' } if code_str.match?(/\A\d+\z/) && code_str.to_i.positive?

    last_err = stderr.to_s.strip
  end
  uri = URI(url)
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = uri.scheme == 'https'
  http.open_timeout = 4
  http.read_timeout = timeout_sec
  req = Net::HTTP::Get.new(uri.request_uri)
  req['Authorization'] = "Bearer #{bearer_token}" unless bearer_token.to_s.empty?
  resp = http.request(req)
  code = resp.code.to_i
  { ok: code == 200, status: code, via: 'net/http' }
rescue StandardError => e
  { ok: false, status: 0, error: last_err.empty? ? e.message : last_err }
end

def probe_public_health(tunnel_url)
  last = { ok: false, status: 0, error: 'no attempt' }
  6.times do |i|
    last = probe_url_status("#{tunnel_url}/health", 5)
    return last if last[:ok]

    sleep 2 if i < 5
  end
  last
end

def probe_public_auth(tunnel_url, api_key)
  last = { ok: false, status: 0, error: 'no attempt' }
  3.times do |i|
    last = probe_url_status("#{tunnel_url}/mcp", 5, api_key)
    return last if last[:ok] || last[:status] == 401

    sleep 1.5 if i < 2
  end
  last
end

def write_bg_status(payload)
  ensure_dirs
  File.write(BG_STATUS_FILE, JSON.generate(payload))
  File.chmod(0o600, BG_STATUS_FILE)
rescue StandardError
  nil
end

def read_bg_status
  JSON.parse(File.read(BG_STATUS_FILE))
rescue StandardError
  nil
end

def detect_background_method
  return 'tmux' if which('tmux')
  return 'screen' if which('screen')

  'nohup'
end

def launch_background(flags)
  ensure_dirs
  puts '[fik] Stopped previous session.' if stop_existing_session
  method = detect_background_method
  child_args = [RbConfig.ruby, File.expand_path(__FILE__), 'start', '--bg-child', '--port', flags[:port].to_s, '--home', flags[:home]]
  child_args << '--read-only' if flags[:read_only]
  child_args << '--no-shell' if flags[:no_shell]
  child_args << '--no-tunnel' if flags[:no_tunnel]

  File.open(BG_LOG_FILE, 'w') { |f| f.chmod(0o600) }
  write_bg_status(status: 'launching', method: method, startedAt: Time.now.to_f)
  shell_wrap = 'log="$1"; shift; exec "$@" >"$log" 2>&1'

  if method == 'tmux'
    system('tmux', 'kill-session', '-t', BG_SESSION_NAME, out: '/dev/null', err: '/dev/null')
    pid = spawn('tmux', 'new-session', '-d', '-s', BG_SESSION_NAME, '--', 'sh', '-c', shell_wrap, '_', BG_LOG_FILE, *child_args,
                in: '/dev/null', out: '/dev/null', err: '/dev/null', pgroup: true)
    Process.detach(pid)
  elsif method == 'screen'
    system('screen', '-S', BG_SESSION_NAME, '-X', 'quit', out: '/dev/null', err: '/dev/null')
    pid = spawn('screen', '-dmS', BG_SESSION_NAME, 'sh', '-c', shell_wrap, '_', BG_LOG_FILE, *child_args,
                in: '/dev/null', out: '/dev/null', err: '/dev/null', pgroup: true)
    Process.detach(pid)
  else
    cmd = which('nohup') ? ['nohup', *child_args] : child_args
    pid = spawn(*cmd, in: '/dev/null', out: [BG_LOG_FILE, 'w'], err: %i[child out], pgroup: true)
    Process.detach(pid)
  end

  puts "[fik] Starting in background via #{method}..."
  deadline = Time.now + 240
  last_count = 0
  while Time.now < deadline
    if File.exist?(BG_LOG_FILE)
      lines = File.read(BG_LOG_FILE).lines.map(&:chomp).reject(&:empty?)
      while last_count < lines.length
        line = lines[last_count]
        last_count += 1
        puts line if line.start_with?('[fik] ') && !line.start_with?('[fik] Error:')
      end
    end
    st = read_state
    if st && process_alive?(st['serverPid'])
      st['backgroundMode'] = method
      st['sessionName'] = method == 'nohup' ? nil : BG_SESSION_NAME
      write_state(st)
      print_banner(st)
      return
    end
    bg = read_bg_status
    raise(bg['error'] || 'Background start failed. Check ~/.fik/bg.log') if bg && bg['status'] == 'error'
    if bg && bg['pid'] && !process_alive?(bg['pid']) && read_state.nil?
      tail = read_log_tail(BG_LOG_FILE)
      raise "Background process exited early.#{tail.empty? ? '' : "\n#{tail}"}"
    end
    sleep 0.2
  end
  tail = read_log_tail(BG_LOG_FILE)
  raise "Timed out waiting for background session.#{tail.empty? ? '' : "\n#{tail}"}"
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
  if state['backgroundMode']
    sess = state['sessionName'] ? ": #{state['sessionName']}" : ''
    puts "Session:  background (#{state['backgroundMode']}#{sess}) — safe to close terminal"
  else
    puts 'Session:  detached — keeps running on exit (or --background)'
  end
  puts ''
  puts 'Agent Config (JSON):'
  puts JSON.pretty_generate(cfg)
  puts border
  puts 'Link expired? Just run `start fik` again for a new key & tunnel.'
  puts 'Stop: fik stop   |   Status: fik status   |   Help: fik help   |   Check: fik doctor'
  puts ''
end

def sanitize_log_token(val, max_len = 80)
  cleaned = val.to_s.gsub(/[^\x21-\x7e]/, '')[0, max_len]
  cleaned.nil? || cleaned.empty? ? '-' : cleaned
end

def append_audit_log(status, duration_ms, method, pathname, detail, ip)
  ensure_dirs
  ts = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ')
  line = "#{ts} #{status} #{duration_ms}ms #{sanitize_log_token(method, 12)} #{sanitize_log_token(pathname, 120)} #{sanitize_log_token(detail, 80)} #{sanitize_log_token(ip, 64)}\n"
  File.open(AUDIT_LOG_FILE, File::WRONLY | File::CREAT | File::APPEND, 0o600) { |f| f.write(line) }
rescue StandardError
  nil
end

def parse_args(argv)
  command = 'start'
  flags = { read_only: false, no_shell: false, no_tunnel: false, keepalive: false, background: false, bg_child: false, show_key: false, port: 0, home: Dir.home, key: '', log_target: 'audit', log_lines: 50 }
  i = 0
  while i < argv.length
    tok = argv[i]
    case tok
    when 'start', 'stop', 'status', 'restart', 'doctor', 'logs', 'update', 'uninstall', 'help', 'serve', 'version' then command = tok
    when 'audit', 'server', 'tunnel', 'bg', 'fik'
      flags[:log_target] = tok if command == 'logs'
    when '--read-only' then flags[:read_only] = true
    when '--no-shell' then flags[:no_shell] = true
    when '--no-tunnel' then flags[:no_tunnel] = true
    when '--keepalive' then flags[:keepalive] = true
    when '--background', '--bg' then flags[:background] = true
    when '--bg-child' then flags[:bg_child] = true
    when '--show-key' then flags[:show_key] = true
    when '-n', '--lines'
      i += 1
      n = Integer(argv[i])
      raise 'Invalid --lines value. Use 1-500.' if n < 1 || n > 500

      flags[:log_lines] = n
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
  api_key = ENV['FIK_API_KEY'].to_s.empty? ? flags[:key].to_s : ENV['FIK_API_KEY'].to_s
  raise 'Missing API key (expected FIK_API_KEY env or --key flag).' if api_key.empty?

  config = { api_key: api_key, read_only: flags[:read_only], no_shell: flags[:no_shell], home: flags[:home] }
  server = WEBrick::HTTPServer.new(
    BindAddress: '127.0.0.1',
    Port: flags[:port],
    Logger: WEBrick::Log.new(File::NULL),
    AccessLog: []
  )
  server.mount_proc('/') do |req, res|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    detail = '-'
    begin
      if req.path == '/health' && req.request_method == 'GET'
        send_json(res, 200, { ok: true, service: 'fik' })
        next
      end
      unless verify_bearer(req, config[:api_key])
        send_json(res, 401, { error: 'Unauthorized. Provide Authorization: Bearer <api_key>.' })
        next
      end
      if req.path == '/mcp'
        req_proto = req['mcp-protocol-version'].to_s.strip
        res['MCP-Protocol-Version'] = SUPPORTED_MCP_VERSIONS.include?(req_proto) ? req_proto : SUPPORTED_MCP_VERSIONS[0]
      end
      case [req.request_method, req.path]
      when ['GET', '/mcp']
        send_json(res, 200, { name: 'fik-host', version: VERSION, transport: 'streamable-http', protocolVersions: SUPPORTED_MCP_VERSIONS, tools: tool_definitions(config).map { |t| t[:name] } })
      when ['POST', '/mcp']
        body = read_json_body(req)
        if body['method'].is_a?(String)
          detail = if body['method'] == 'tools/call' && body['params'].is_a?(Hash) && body['params']['name'].is_a?(String)
                     "tools/call:#{body['params']['name']}"
                   else
                     body['method']
                   end
        end
        reply = handle_mcp_rpc(config, body)
        if reply.nil?
          res.status = 204
          res.body = ''
        else
          send_json(res, 200, reply)
        end
      when ['GET', '/api/v1/host/info'] then send_json(res, 200, run_host_info(config))
      when ['GET', '/api/v1/logs/tail'] then send_json(res, 200, run_log_tail(config, req.query['path'] || 'tunnel', req.query['lines'] || 50))
      when ['GET', '/api/v1/proc/list'] then send_json(res, 200, run_proc_list)
      when ['GET', '/api/v1/cron/list'] then send_json(res, 200, run_cron_list)
      when ['GET', '/api/v1/fs/list'] then send_json(res, 200, run_fs_list(config, req.query['path'] || '.'))
      when ['GET', '/api/v1/fs/search']
        content_flag = %w[true 1].include?(req.query['content'].to_s.downcase)
        send_json(res, 200, run_fs_search(config, req.query['query'].to_s, req.query['path'] || '.', content_flag, req.query['maxResults'] || 50))
      when ['GET', '/api/v1/fs/read'] then send_json(res, 200, run_fs_read(config, req.query['path']))
      when ['POST', '/api/v1/fs/write']
        body = read_json_body(req)
        send_json(res, 200, run_fs_write(config, body['path'], body['content']))
      when ['POST', '/api/v1/fs/patch']
        body = read_json_body(req)
        send_json(res, 200, run_fs_patch(config, body['path'], body['search'], body['replace'], body['replaceAll'] == true))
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
    ensure
      unless req.path == '/health' && req.request_method == 'GET'
        elapsed_ms = [(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000, 0].max.to_i
        cf_ip = req['cf-connecting-ip'].to_s.strip
        xff = req['x-forwarded-for'].to_s.split(',').first.to_s.strip
        remote = req.peeraddr&.[](3).to_s
        ip = !cf_ip.empty? ? cf_ip : (!xff.empty? ? xff : remote)
        append_audit_log(res.status, elapsed_ms, req.request_method, req.path, detail, ip)
      end
    end
  end
  actual_port = server.config[:Port]
  $stdout.puts JSON.generate(ready: true, port: actual_port, pid: Process.pid, keyHash: sha256_hex(api_key))
  $stdout.flush
  trap('HUP', 'IGNORE')
  trap('TERM') { server.shutdown }
  trap('INT') { server.shutdown }
  server.start
end

def run_start(flags)
  return launch_background(flags) if flags[:background] && !flags[:bg_child]

  ensure_dirs
  if flags[:bg_child]
    write_bg_status(status: 'starting', pid: Process.pid)
  elsif stop_existing_session
    puts '[fik] Stopped previous session.'
  end

  api_key = generate_api_key
  expected_key_hash = sha256_hex(api_key)
  mode = flags[:read_only] ? 'read-only' : (flags[:no_shell] ? 'no-shell' : 'full')
  args = [RbConfig.ruby, File.expand_path(__FILE__), 'serve', '--port', flags[:port].to_s, '--home', flags[:home]]
  args << '--read-only' if flags[:read_only]
  args << '--no-shell' if flags[:no_shell]

  File.open(SERVER_LOG_FILE, 'w') { |f| f.chmod(0o600) }
  server_pid = spawn({ 'FIK_API_KEY' => api_key }, *args, in: '/dev/null', out: [SERVER_LOG_FILE, 'w'], err: [LOG_FILE, 'a'], pgroup: true)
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
  if info['keyHash'] != expected_key_hash
    kill_pid(info['pid'])
    raise 'Local server key mismatch detected. Aborting start.'
  end
  local_auth = probe_url_status("http://127.0.0.1:#{info['port']}/mcp", 4, api_key)
  unless local_auth[:ok]
    kill_pid(info['pid'])
    detail = local_auth[:status].to_i.positive? ? "HTTP #{local_auth[:status]}" : (local_auth[:error] || 'unreachable')
    raise "Local /mcp auth self-check failed (#{detail}). Aborting start."
  end
  puts "[fik] Local API + MCP server running on http://127.0.0.1:#{info['port']}"

  tunnel_url = "http://127.0.0.1:#{info['port']}"
  tunnel_pid = nil
  public_health = 'local-only'
  unless flags[:no_tunnel]
    begin
      cf_bin = resolve_cloudflared
      puts '[fik] Opening temporary Cloudflare quick tunnel...'
      tunnel_url, tunnel_pid = start_tunnel(cf_bin, info['port'])
      check = probe_public_health(tunnel_url)
      if check[:ok]
        public_health = 'ok'
        puts "[fik] Public health check: OK (HTTP #{check[:status]})"
        auth_check = probe_public_auth(tunnel_url, api_key)
        if auth_check[:ok]
          puts "[fik] Public auth check: OK (HTTP #{auth_check[:status]})"
        else
          ad = auth_check[:status].to_i.positive? ? "HTTP #{auth_check[:status]}" : (auth_check[:error] || 'unreachable')
          puts "[fik] Warning: Public auth check failed for #{tunnel_url}/mcp (#{ad}). Run \"fik doctor\" to inspect."
        end
      else
        public_health = 'unreachable'
        detail = check[:status].to_i.positive? ? "HTTP #{check[:status]}" : (check[:error] || 'unreachable')
        puts "[fik] Warning: Public health check failed for #{tunnel_url}/health (#{detail}). Tunnel may still be propagating or outbound HTTPS may be blocked. Run \"fik doctor\" to inspect."
      end
    rescue StandardError
      kill_pid(info['pid'])
      raise
    end
  end

  prev_bg = flags[:bg_child] ? read_bg_status : nil
  bg_method = prev_bg && prev_bg['method']
  state = {
    'version' => VERSION,
    'runtime' => 'ruby',
    'serverPid' => info['pid'],
    'tunnelPid' => tunnel_pid,
    'workerPid' => flags[:bg_child] ? Process.pid : nil,
    'backgroundMode' => bg_method,
    'sessionName' => (bg_method && bg_method != 'nohup') ? BG_SESSION_NAME : nil,
    'port' => info['port'],
    'home' => flags[:home],
    'mode' => mode,
    'publicHealth' => public_health,
    'tunnelUrl' => tunnel_url,
    'mcpUrl' => "#{tunnel_url}/mcp",
    'apiUrl' => "#{tunnel_url}/api/v1",
    'apiKey' => api_key,
    'startedAt' => Time.now.utc.iso8601
  }
  write_state(state)
  if flags[:bg_child]
    write_bg_status(status: 'running', pid: Process.pid, method: bg_method)
    run_keepalive_loop(info['port'], true)
    return
  end
  print_banner(state)
  $stdout.flush
  if flags[:keepalive]
    puts '[fik] Keepalive active (silent ping every 60s). Press Ctrl+C to return to shell; fik stays running.'
    $stdout.flush
    run_keepalive_loop(info['port'], false)
  end
end

def run_keepalive_loop(port, silent = false)
  stopped = false
  trap('HUP', 'IGNORE') if silent
  trap('INT') { stopped = true }
  trap('TERM') { stopped = true }
  until stopped
    60.times do
      return if stopped

      sleep 1
    end
    begin
      Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/health"))
    rescue StandardError
      nil
    end
    next if silent

    begin
      $stdout.write("\0")
      $stdout.flush
    rescue StandardError
      return
    end
  end
end

def run_doctor
  puts "fik doctor (v#{VERSION}, ruby #{RUBY_VERSION}, #{RbConfig::CONFIG['host_os']}/#{RbConfig::CONFIG['host_cpu']})"
  puts ''
  local_bin = File.join(Dir.home, '.local', 'bin')
  in_path = ENV.fetch('PATH', '').split(File::PATH_SEPARATOR).include?(local_bin)
  puts "[#{in_path ? 'OK' : 'WARN'}] ~/.local/bin in PATH: #{in_path ? 'yes' : 'no (add export PATH="$HOME/.local/bin:$PATH")'}"

  test_url = 'https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh'
  if which('curl')
    v4 = probe_url_status(test_url, 8)
    puts "[#{v4[:ok] ? 'OK' : 'FAIL'}] GitHub reachability (curl -4): #{v4[:ok] ? "HTTP #{v4[:status]}" : (v4[:error] || "HTTP #{v4[:status]}")}"
    out, = Open3.capture3('curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '5', '--max-time', '8', test_url)
    code = out.to_s.strip
    puts "[#{code == '200' ? 'OK' : 'WARN'}] GitHub reachability (default curl): HTTP #{code.empty? ? 'failed' : code}"
  else
    puts '[WARN] curl not found'
  end

  cf_found = nil
  ['cloudflared', File.join(BIN_DIR, 'cloudflared'), File.join(local_bin, 'cloudflared'), '/usr/local/bin/cloudflared'].each do |bin|
    out, err, st = Open3.capture3(bin, '--version')
    if st.success?
      cf_found = "#{bin} (#{(out + err).lines.first.to_s.strip})"
      break
    end
  rescue StandardError
    nil
  end
  puts "[#{cf_found ? 'OK' : 'WARN'}] cloudflared: #{cf_found || 'not installed yet (downloads on start fik)'}"

  bg_tools = %w[tmux screen nohup].select { |t| which(t) }
  puts "[#{bg_tools.empty? ? 'WARN' : 'OK'}] Background tools: #{bg_tools.empty? ? 'none' : bg_tools.join(', ')}"

  has_uapi = File.exist?('/usr/bin/uapi') || !which('uapi').nil?
  puts "[#{has_uapi ? 'OK' : 'INFO'}] cPanel uapi: #{has_uapi ? 'available' : 'not found (non-cPanel host)'}"

  state = read_state
  return puts('[INFO] Active session: none') unless state

  srv_live = process_alive?(state['serverPid'])
  puts "[#{srv_live ? 'OK' : 'FAIL'}] Local server PID #{state['serverPid']}: #{srv_live ? 'running' : 'stopped'}"
  if state['tunnelPid']
    tun_live = process_alive?(state['tunnelPid'])
    puts "[#{tun_live ? 'OK' : 'FAIL'}] Tunnel PID #{state['tunnelPid']}: #{tun_live ? 'running' : 'stopped'}"
  end
  if state['backgroundMode']
    sess = state['sessionName'] ? " (#{state['sessionName']})" : ''
    puts "[INFO] Background mode: #{state['backgroundMode']}#{sess}"
  end
  if srv_live
    lc = probe_url_status("http://127.0.0.1:#{state['port']}/health", 4)
    puts "[#{lc[:ok] ? 'OK' : 'FAIL'}] Local /health: #{lc[:ok] ? 'HTTP 200' : (lc[:error] || "HTTP #{lc[:status]}")}"
    if state['apiKey']
      la = probe_url_status("http://127.0.0.1:#{state['port']}/mcp", 4, state['apiKey'])
      la_msg = la[:ok] ? 'HTTP 200' : (la[:status] == 401 ? 'HTTP 401 (key mismatch — run "start fik")' : (la[:error] || "HTTP #{la[:status]}"))
      puts "[#{la[:ok] ? 'OK' : 'FAIL'}] Local /mcp auth: #{la_msg}"
    end
  end
  return unless state['tunnelUrl'].to_s.start_with?('https://')

  pc = probe_url_status("#{state['tunnelUrl']}/health", 6)
  puts "[#{pc[:ok] ? 'OK' : 'FAIL'}] Public /health: #{pc[:ok] ? 'HTTP 200' : (pc[:error] || "HTTP #{pc[:status]}")}"
  return unless pc[:ok] && state['apiKey']

  pa = probe_url_status("#{state['tunnelUrl']}/mcp", 6, state['apiKey'])
  pa_msg = pa[:ok] ? 'HTTP 200' : (pa[:status] == 401 ? 'HTTP 401 (proxy/tunnel rejected Authorization header)' : (pa[:error] || "HTTP #{pa[:status]}"))
  puts "[#{pa[:ok] ? 'OK' : 'FAIL'}] Public /mcp auth: #{pa_msg}"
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
  %w[fik start uninstall].each do |name|
    link_path = File.join('/usr/local/bin', name)
    expected = File.join(bin_dir, name)
    next unless File.symlink?(link_path) && File.readlink(link_path) == expected

    File.delete(link_path)
    puts "[fik] Removed #{link_path}"
  end
  puts '[fik] Uninstalled cleanly.'
end

def run_logs(flags)
  targets = {
    'audit' => AUDIT_LOG_FILE,
    'server' => SERVER_LOG_FILE,
    'tunnel' => TUNNEL_LOG_FILE,
    'bg' => BG_LOG_FILE,
    'fik' => LOG_FILE
  }
  key = flags[:log_target] || 'audit'
  file_path = targets[key]
  raise "Unknown log target: #{key}. Use audit, server, tunnel, bg, or fik." unless file_path

  unless File.exist?(file_path)
    puts "[fik] No #{key} log entries yet (#{file_path})."
    return
  end
  content = read_log_tail(file_path, flags[:log_lines] || 50)
  if content.empty?
    puts "[fik] #{key} log is empty (#{file_path})."
    return
  end
  puts content
end

def run_update
  runtime = ENV['FIK_RUNTIME'].to_s.empty? ? 'ruby' : ENV['FIK_RUNTIME']
  install_url = 'https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh'
  puts "[fik] Updating fik (runtime: #{runtime})..."
  script = <<~SH
    tmp=$(mktemp) || exit 1
    trap 'rm -f "$tmp"' EXIT
    if command -v curl >/dev/null 2>&1; then
      curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp" || curl -fSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$tmp" "$1"
    else
      echo "[fik] Error: curl or wget is required to update." >&2
      exit 1
    fi
    if command -v bash >/dev/null 2>&1; then bash "$tmp"; else sh "$tmp"; fi
  SH
  ok = system({ 'FIK_RUNTIME' => runtime }, 'sh', '-c', script, '_', install_url)
  raise "Update failed (exit code #{$?.exitstatus || 1})." unless ok

  state = read_state
  puts '[fik] Active session is still running the previous version. Run "start fik" to restart with the updated CLI.' if state && process_alive?(state['serverPid'])
end

def print_help
  puts <<~HELP
    fik v#{VERSION} (ruby) - Instant MCP + REST API bridge for your web host
    Repo: #{REPO_URL}

    Usage:
      start fik [options]     Start (or restart with new key & tunnel)
      fik start [options]     Same as "start fik"
      fik restart [options]   Rotate API key and open a fresh tunnel
      fik stop                Stop running server, tunnel, and background session
      fik status [--show-key] Check active server, tunnel, and background status
      fik logs [target] [-n N] Tail audit (default), server, tunnel, bg, or fik log
      fik doctor              Diagnose PATH, curl -4, cloudflared, and auth health
      fik update              Download and install the latest fik release
      uninstall fik           Stop fik and remove CLI files and state
      fik uninstall           Same as "uninstall fik"
      fik version             Print version

    Options:
      --background, --bg      Recommended when away from screen. Detaches via tmux,
                              screen, or nohup so fik keeps running even if your
                              terminal closes or times out. (Logs: ~/.fik/bg.log)
      --keepalive             Keeps your current terminal open with a silent ping
                              every 60s to prevent idle logout. Ctrl+C returns to
                              the shell while fik stays running. (Mutually exclusive
                              with --background.)
      --no-shell              Allows file edits, search, logs, and cPanel UAPI, but
                              blocks arbitrary shell commands (shell_exec).
      --read-only             Inspect-only mode. Allows host info, logs, processes,
                              cron list, and file list/search/read. Blocks edits,
                              deletes, cPanel changes, and shell commands.
      --port <number>         Bind local server to a fixed port on 127.0.0.1
                              (defaults to an auto-assigned free port).
      --home <dir>            Confine file tools to <dir> (default: $HOME).
      --no-tunnel             Run locally on 127.0.0.1 without opening a public
                              Cloudflare Tunnel (useful for local testing).

    Tip: Closing your terminal without stopping fik?
      Use "start fik --background" so it survives terminal disconnects.
      Check status anytime with "fik status" and stop it with "fik stop".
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
  when 'doctor' then run_doctor
  when 'logs' then run_logs(flags)
  when 'update' then run_update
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
    if state['backgroundMode']
      sess = state['sessionName'] ? ": #{state['sessionName']}" : ''
      puts "      Session: background (#{state['backgroundMode']}#{sess})"
    end
    puts "      Started: #{state['startedAt']}"
    puts(flags[:show_key] ? "      API Key: #{state['apiKey']}" : '      API Key: (hidden — pass --show-key to display)')
  else
    begin
      run_start(flags)
    rescue StandardError => e
      write_bg_status(status: 'error', pid: Process.pid, error: e.message) if flags[:bg_child]
      raise
    end
  end
rescue StandardError => e
  warn "[fik] Error: #{e.message}"
  exit 1
end
