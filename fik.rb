#!/usr/bin/env ruby
# frozen_string_literal: true
# fik v1.5.1 - Zero-dependency MCP + REST API host bridge over Cloudflare Quick Tunnel.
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
require 'thread'
require 'time'
require 'timeout'
require 'tmpdir'
require 'uri'
require 'webrick'

VERSION = '1.5.1'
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
KA_SESSION_NAME = 'fik-keepalive'
MAX_BODY_BYTES = 1024 * 1024
MAX_READ_BYTES = 512 * 1024
MAX_SHELL_OUTPUT = 128 * 1024
MAX_SEARCH_FILES = 2000
MAX_ACTIVITY_LOGS = 200
UI_SESSION_TTL_SEC = 24 * 60 * 60
UI_MIN_PASSWORD_LEN = 6
UI_STARTUP_CODE_TTL_SEC = 5 * 60
UI_LOCKOUT_THRESHOLD = 5
UI_LOCKOUT_RESET_WINDOW_SEC = 15 * 60
DEFAULT_MAX_LIFETIME_MIN = 240
MAX_LIFETIME_LIMIT_MIN = 1440
NO_SUDO_RE = /(?:^|[;&|(\n`]\s*)(sudo|su|doas|pkexec|visudo)(?=\s|$|[;&|)])/i.freeze
NO_ROOT_CMD_RE = %r{(?:^|[;&|(\n`]\s*)(chown|useradd|usermod|userdel|groupadd|passwd|mount|umount|systemctl|service|iptables|ufw|apt|apt-get|yum|dnf|apk|pacman|reboot|shutdown|poweroff|mkfs(?:\.[a-z0-9]+)?|fdisk)(?=\s|$|[;&|)])}i.freeze
NO_ROOT_SYS_PATH_RE = %r{(?:\s|^)(/etc|/boot|/sbin|/proc|/sys|/dev/(?:sd|nvme|vd|hd))(?:/|\s|$)}i.freeze
NO_ROOT_RM_ROOT_RE = %r{(rm\s+[^\n]*\s+/(?:\s|$|\*))}i.freeze
SAFE_SYSINFO_TARGET_RE = %r{/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg))(?=\s|$|[;&|)])}i.freeze
SAFE_SYSINFO_WRITE_RE = %r{(?:>\s*/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg)))|(?:(?:^|[;&|(\n`]\s*)(?:tee|rm|mv|cp|chmod|chown|truncate|dd|ln|sed\s+-i)\b[^;&|\n]*/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg)))}i.freeze
SAFE_SYSTEMCTL_VERSION_RE = /(?:^|[;&|(\n`]\s*)systemctl\s+--version(?=\s|$|[;&|)])/i.freeze
SKIP_SEARCH_DIRS = %w[node_modules .git .hg .svn].freeze

def running_as_root?
  Process.respond_to?(:euid) && Process.euid == 0
rescue StandardError
  false
end

def effective_user(config)
  if running_as_root?
    return config[:no_root] ? 'nobody' : 'root'
  end

  require 'etc'
  pw = Etc.getpwuid(Process.uid)
  return pw.name if pw && pw.name && !pw.name.empty?

  Process.uid.to_s
rescue StandardError
  'unknown'
end

def world_accessible_dir?(dir_path)
  st = File.stat(dir_path)
  st.directory? && (st.mode & 0o005) == 0o005
rescue StandardError
  false
end

def dir_writable_by_ids?(dir_path, uid, gid)
  st = File.stat(dir_path)
  return false unless st.directory?

  mode = st.mode & 0o777
  return true if st.uid == uid && (mode & 0o300) == 0o300
  return true if st.gid == gid && (mode & 0o030) == 0o030

  (mode & 0o003) == 0o003
rescue StandardError
  false
end

def host_root_writable?(config)
  home = config[:home].to_s
  return false if home.empty?

  if running_as_root? && config[:no_root]
    drop = resolve_unprivileged_ids
    return dir_writable_by_ids?(home, drop[:uid], drop[:gid])
  end
  File.writable?(home) && File.executable?(home)
rescue StandardError
  false
end

def ensure_writable_workspace(drop)
  preferred = '/tmp/fik-workspace'
  uid = drop[:uid]
  gid = drop[:gid]
  begin
    if File.exist?(preferred) || File.symlink?(preferred)
      lst = File.lstat(preferred)
      if !lst.symlink? && lst.directory? && [0, uid].include?(lst.uid)
        File.chown(uid, gid, preferred)
        File.chmod(0o700, preferred)
        return preferred
      end
    else
      Dir.mkdir(preferred, 0o700)
      File.chown(uid, gid, preferred)
      File.chmod(0o700, preferred)
      return preferred
    end
  rescue StandardError
    nil
  end
  begin
    unique_dir = Dir.mktmpdir('fik-workspace-', '/tmp')
    File.chown(uid, gid, unique_dir)
    File.chmod(0o700, unique_dir)
    unique_dir
  rescue StandardError
    ''
  end
end

def resolve_default_host_root(no_root, read_only)
  homedir = Dir.home
  if running_as_root? && no_root && File.expand_path(homedir) == '/root'
    cwd = File.expand_path(Dir.pwd)
    candidate = ''
    if cwd != '/' && cwd != '/root' && !cwd.start_with?('/root/') && world_accessible_dir?(cwd)
      candidate = cwd
    elsif world_accessible_dir?('/content')
      candidate = '/content'
    elsif world_accessible_dir?('/tmp')
      candidate = '/tmp'
    end
    unless read_only
      drop = resolve_unprivileged_ids
      if candidate.empty? || candidate == '/tmp' || !dir_writable_by_ids?(candidate, drop[:uid], drop[:gid])
        ws = ensure_writable_workspace(drop)
        return ws unless ws.empty?
      end
    end
    return candidate unless candidate.empty?
  end
  homedir
end

def resolve_unprivileged_ids
  if File.exist?('/etc/passwd')
    File.foreach('/etc/passwd') do |line|
      parts = line.chomp.split(':')
      next unless parts[0] == 'nobody' && parts.length >= 6

      uid = Integer(parts[2], exception: false)
      gid = Integer(parts[3], exception: false)
      if uid && uid.positive? && gid && gid.positive?
        return { user: 'nobody', uid: uid, gid: gid, home: parts[5].to_s.empty? ? '/nonexistent' : parts[5] }
      end
    end
  end
  { user: 'nobody', uid: 65_534, gid: 65_534, home: '/nonexistent' }
rescue StandardError
  { user: 'nobody', uid: 65_534, gid: 65_534, home: '/nonexistent' }
end

def get_drop_ids_if_needed(config)
  (running_as_root? && config[:no_root]) ? resolve_unprivileged_ids : nil
end

def build_safe_child_env(config, drop)
  path_val = ENV['PATH'].to_s.empty? ? '/usr/local/bin:/usr/bin:/bin' : ENV['PATH'].to_s
  if drop
    return {
      'PATH' => path_val,
      'HOME' => drop[:home],
      'USER' => drop[:user],
      'LOGNAME' => drop[:user],
      'LANG' => ENV['LANG'].to_s.empty? ? 'C.UTF-8' : ENV['LANG'].to_s
    }
  end
  env = ENV.to_h.merge('HOME' => config[:home])
  env.delete('FIK_API_KEY')
  env.delete('FIK_UI_PASSWORD')
  env
end

def parse_max_lifetime_sec(flags)
  env_sec = Float(ENV['FIK_MAX_LIFETIME_SEC'].to_s, exception: false)
  if env_sec && env_sec.finite? && env_sec.positive? && env_sec <= MAX_LIFETIME_LIMIT_MIN * 60
    return env_sec
  end

  mins = (flags && flags[:max_lifetime_min] ? flags[:max_lifetime_min].to_i : DEFAULT_MAX_LIFETIME_MIN)
  mins = [[mins, 1].max, MAX_LIFETIME_LIMIT_MIN].min
  mins * 60
end

def parse_startup_code_ttl_sec
  env_sec = Float(ENV['FIK_STARTUP_CODE_TTL_SEC'].to_s, exception: false)
  return env_sec if env_sec && env_sec.finite? && env_sec.positive? && env_sec <= 3600

  UI_STARTUP_CODE_TTL_SEC
end

def drop_process_privileges!(drop)
  begin
    Process.groups = []
  rescue NotImplementedError, Errno::EPERM
    nil
  end
  Process::Sys.setgid(drop[:gid])
  Process::Sys.setuid(drop[:uid])
end

def run_fs_op_as_dropped(config)
  drop = resolve_unprivileged_ids
  rd, wr = IO.pipe
  pid = Process.fork do
    rd.close
    payload = begin
      drop_process_privileges!(drop)
      { ok: true, result: yield }
    rescue Errno::EACCES, Errno::EPERM => e
      { ok: false, error: "#{e.message} (host root: #{config[:home]}, effective user: nobody; pass --home <dir> to change it or disable no-root)" }
    rescue StandardError => e
      { ok: false, error: e.message }
    end
    wr.write(JSON.generate(payload))
    wr.close
    exit!(0)
  end
  wr.close
  raw = rd.read
  rd.close
  Process.wait(pid)
  parsed = begin
    JSON.parse(raw)
  rescue StandardError
    nil
  end
  raise 'Dropped-privilege worker returned invalid output.' unless parsed.is_a?(Hash)
  raise(parsed['error'] || 'Operation denied under dropped privileges (noRoot).') unless parsed['ok']

  parsed['result']
end

def capture_with_drop(config, argv, chdir = nil, timeout_sec = nil)
  drop = get_drop_ids_if_needed(config)
  env = build_safe_child_env(config, drop)
  out_r, out_w = IO.pipe
  err_r, err_w = IO.pipe
  pid = Process.fork do
    out_r.close
    err_r.close
    $stdin.reopen('/dev/null', 'r')
    $stdout.reopen(out_w)
    $stderr.reopen(err_w)
    out_w.close
    err_w.close
    Dir.chdir(chdir) if chdir
    drop_process_privileges!(drop) if drop
    exec(env, *argv, unsetenv_others: true)
  rescue StandardError => e
    warn e.message
    exit!(127)
  end
  out_w.close
  err_w.close
  stdout = +''
  stderr = +''
  t_out = Thread.new { stdout << out_r.read.to_s }
  t_err = Thread.new { stderr << err_r.read.to_s }
  timed_out = false
  status = nil
  begin
    if timeout_sec
      Timeout.timeout(timeout_sec) { _, status = Process.wait2(pid) }
    else
      _, status = Process.wait2(pid)
    end
  rescue Timeout::Error
    timed_out = true
    begin
      Process.kill('KILL', pid)
    rescue Errno::ESRCH, Errno::EPERM
      nil
    end
    begin
      _, status = Process.wait2(pid)
    rescue Errno::ECHILD
      nil
    end
  end
  t_out.join(1)
  t_err.join(1)
  out_r.close unless out_r.closed?
  err_r.close unless err_r.closed?
  [stdout, stderr, status, timed_out]
end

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
  kill_pid(state['keepalivePid'])
  kill_pid(state['tunnelPid'])
  kill_pid(state['serverPid'])
  stop_background_session(state)
  begin
    pid = spawn('tmux', 'kill-session', '-t', KA_SESSION_NAME, in: '/dev/null', out: '/dev/null', err: '/dev/null')
    Process.detach(pid)
  rescue StandardError
    nil
  end
  begin
    pid = spawn('screen', '-S', KA_SESSION_NAME, '-X', 'quit', in: '/dev/null', out: '/dev/null', err: '/dev/null')
    Process.detach(pid)
  rescue StandardError
    nil
  end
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

def generate_ui_password
  format('%06d', SecureRandom.random_number(1_000_000))
end

def hash_ui_password(salt, password)
  sha256_hex("#{salt}:#{password}")
end

def secure_equal?(a, b)
  OpenSSL.fixed_length_secure_compare(sha256_bin(a.to_s), sha256_bin(b.to_s))
rescue StandardError
  false
end

def verify_ui_password(runtime, candidate)
  return false unless candidate.is_a?(String) && !candidate.empty?

  actual = hash_ui_password(runtime[:ui_salt], candidate)
  secure_equal?(actual, runtime[:ui_pass_hash])
end

def parse_cookies(req)
  out = {}
  req['Cookie'].to_s.split(';').each do |part|
    next unless part.include?('=')

    k, v = part.split('=', 2)
    out[k.strip] = v.strip
  end
  out
end

def https_request?(req)
  return true if req['X-Forwarded-Proto'].to_s.downcase.include?('https')

  req['CF-Visitor'].to_s.downcase.include?('https')
end

def get_ui_session(req, runtime)
  token = parse_cookies(req)['fik_ui'].to_s
  return nil if token.empty?

  runtime[:mutex].synchronize do
    sess = runtime[:ui_sessions][token]
    return nil unless sess

    if Time.now.to_f > sess[:expires_at]
      runtime[:ui_sessions].delete(token)
      return nil
    end
    [token, sess.dup]
  end
end

def check_global_lockout(runtime)
  now = Time.now.to_f
  runtime[:mutex].synchronize do
    if runtime[:lock_until].positive? && now < runtime[:lock_until]
      return [(runtime[:lock_until] - now).ceil, 1].max
    end
    if runtime[:last_fail_at].positive? && (now - runtime[:last_fail_at]) > UI_LOCKOUT_RESET_WINDOW_SEC
      runtime[:fail_count] = 0
      runtime[:lock_until] = 0.0
    end
  end
  0
end

def record_global_auth_failure(runtime)
  now = Time.now.to_f
  runtime[:mutex].synchronize do
    if runtime[:last_fail_at].positive? && (now - runtime[:last_fail_at]) > UI_LOCKOUT_RESET_WINDOW_SEC && now >= runtime[:lock_until]
      runtime[:fail_count] = 0
    end
    runtime[:fail_count] += 1
    runtime[:last_fail_at] = now
    if runtime[:fail_count] >= 15
      runtime[:lock_until] = now + 900.0
    elsif runtime[:fail_count] >= 10
      runtime[:lock_until] = now + 300.0
    elsif runtime[:fail_count] >= UI_LOCKOUT_THRESHOLD
      runtime[:lock_until] = now + 60.0
    end
  end
end

def reset_global_auth_failures(runtime)
  runtime[:mutex].synchronize do
    runtime[:fail_count] = 0
    runtime[:lock_until] = 0.0
    runtime[:last_fail_at] = 0.0
  end
end

def current_mode_label(config)
  return 'read-only' if config[:read_only]
  return 'no-shell' if config[:no_shell]

  extras = []
  extras << 'no-sudo' if config[:no_sudo]
  extras << 'no-root' if config[:no_root]
  extras.empty? ? 'full' : "full (#{extras.join(', ')})"
end

def check_shell_policy(config, command)
  if config[:no_sudo]
    sudo_match = NO_SUDO_RE.match(command)
    return "Command blocked by no-sudo policy (matched command: #{sudo_match[1]})." if sudo_match
  end

  if config[:no_root]
    sanitized = command.gsub(SAFE_SYSTEMCTL_VERSION_RE) { |m| m.sub(/systemctl\s+--version/i, 'true') }
    if SAFE_SYSINFO_WRITE_RE.match?(command)
      return 'Command blocked by no-root policy (matched write to protected system path).'
    end

    sanitized = sanitized.gsub(SAFE_SYSINFO_TARGET_RE, '__SAFE_SYSINFO__')
    cmd_match = NO_ROOT_CMD_RE.match(sanitized)
    return "Command blocked by no-root policy (matched command: #{cmd_match[1]})." if cmd_match

    path_match = NO_ROOT_SYS_PATH_RE.match(sanitized)
    return "Command blocked by no-root policy (matched path: #{path_match[1]})." if path_match

    return 'Command blocked by no-root policy (matched pattern: rm /).' if NO_ROOT_RM_ROOT_RE.match?(sanitized)

    home_norm = File.expand_path(config[:home] || Dir.home)
    if home_norm != '/root' && !home_norm.start_with?('/root/') && sanitized.match?(%r{(?:^|\s)/root(?:/|\s|$)})
      return "Command blocked by no-root policy (matched path: /root outside host root #{home_norm})."
    end
  end
  ''
end

def verify_bearer(req, expected_key)
  auth = req['Authorization'].to_s
  alt = req['X-Api-Key'].to_s
  candidate = auth.downcase.start_with?('bearer ') ? auth[7..].strip : alt.strip
  return false if candidate.empty?

  secure_equal?(candidate, expected_key)
end

def resolve_confined_path(root_dir, rel_path = '.')
  real_root = File.realpath(root_dir)
  rel = rel_path.is_a?(String) && !rel_path.empty? ? rel_path : '.'
  candidate = File.expand_path(rel, real_root)

  unless candidate == real_root || candidate.start_with?(real_root + File::SEPARATOR)
    raise "Path escapes the configured host root directory (#{real_root}). Pass --home <dir> to change it."
  end

  probe = candidate
  until File.exist?(probe) || File.symlink?(probe)
    parent = File.dirname(probe)
    break if parent == probe

    probe = parent
  end

  if File.exist?(probe) || File.symlink?(probe)
    if File.symlink?(probe) && !File.exist?(probe)
      raise "Symlink target cannot be verified inside the configured host root directory (#{real_root}). Pass --home <dir> to change it."
    end

    begin
      real_probe = File.realpath(probe)
    rescue Errno::ENOENT, Errno::ELOOP
      raise "Symlink target cannot be verified inside the configured host root directory (#{real_root}). Pass --home <dir> to change it."
    end
    unless real_probe == real_root || real_probe.start_with?(real_root + File::SEPARATOR)
      raise "Symlink escapes the configured host root directory (#{real_root}). Pass --home <dir> to change it."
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
      { name: 'fs_write', description: 'Create or overwrite a UTF-8 file inside the confined host root (creates missing parent directories automatically).',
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
  {
    hostname: Socket.gethostname,
    platform: RbConfig::CONFIG['host_os'],
    arch: RbConfig::CONFIG['host_cpu'],
    runtime: "ruby #{RUBY_VERSION}",
    home: config[:home],
    hostRootWritable: host_root_writable?(config),
    effectiveUser: effective_user(config),
    mode: current_mode_label(config),
    disk: disk
  }
end

def run_fs_list(config, rel_path = '.', dropped = false)
  if !dropped && get_drop_ids_if_needed(config)
    return run_fs_op_as_dropped(config) { run_fs_list(config, rel_path, true) }
  end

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

def run_fs_read(config, rel_path, dropped = false)
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?
  if !dropped && get_drop_ids_if_needed(config)
    return run_fs_op_as_dropped(config) { run_fs_read(config, rel_path, true) }
  end

  real_root, target = resolve_confined_path(config[:home], rel_path)
  raise 'Target path is not a regular file.' unless File.file?(target)
  size = File.size(target)
  raise "File exceeds #{MAX_READ_BYTES} byte read limit." if size > MAX_READ_BYTES

  { path: relative_to(real_root, target), size: size, content: File.read(target, encoding: 'UTF-8') }
end

def run_fs_write(config, rel_path, content, dropped = false)
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?
  raise 'Missing required "content" string.' unless content.is_a?(String)
  raise 'Content exceeds 1 MB write limit.' if content.bytesize > MAX_BODY_BYTES
  if !dropped && get_drop_ids_if_needed(config)
    return run_fs_op_as_dropped(config) { run_fs_write(config, rel_path, content, true) }
  end

  real_root, target = resolve_confined_path(config[:home], rel_path)
  FileUtils.mkdir_p(File.dirname(target))
  File.binwrite(target, content)
  { ok: true, path: relative_to(real_root, target), bytesWritten: content.bytesize }
end

def run_fs_search(config, query, rel_path = '.', search_content = false, max_results = 50, dropped = false)
  raise 'Missing required "query" string.' unless query.is_a?(String) && !query.strip.empty?
  if !dropped && get_drop_ids_if_needed(config)
    return run_fs_op_as_dropped(config) { run_fs_search(config, query, rel_path, search_content, max_results, true) }
  end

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

def run_fs_patch(config, rel_path, search, replace, replace_all = false, dropped = false)
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?
  raise 'Missing required non-empty "search" string.' unless search.is_a?(String) && !search.empty?
  raise 'Missing required "replace" string.' unless replace.is_a?(String)
  if !dropped && get_drop_ids_if_needed(config)
    return run_fs_op_as_dropped(config) { run_fs_patch(config, rel_path, search, replace, replace_all, true) }
  end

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

def run_log_tail(config, source_path = 'tunnel', lines = 50, dropped = false)
  count = [[lines.to_i, 1].max, 500].min
  count = 50 if lines.nil? || lines.to_s.strip.empty?
  shortcuts = { 'fik' => LOG_FILE, 'tunnel' => TUNNEL_LOG_FILE, 'server' => SERVER_LOG_FILE }
  key = source_path.is_a?(String) && !source_path.strip.empty? ? source_path.strip : 'tunnel'
  if shortcuts.key?(key)
    if get_drop_ids_if_needed(config)
      raise 'Internal fik log shortcuts (fik, server, tunnel) are blocked when running as root with noRoot enabled because ~/.fik is owned by root. Run "fik logs <name>" on the host terminal, pass a log file path inside the host root, or start with --allow-root if you explicitly trust the agent.'
    end

    target = shortcuts[key]
    label = key
    return { source: label, lines: count, exists: false, content: '' } unless File.exist?(target)
  else
    if !dropped && get_drop_ids_if_needed(config)
      return run_fs_op_as_dropped(config) { run_log_tail(config, key, count, true) }
    end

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

def run_proc_list(config)
  drop = get_drop_ids_if_needed(config)
  user = drop ? drop[:user] : ENV['USER'].to_s
  user = Etc.getpwuid(Process.uid).name if !drop && user.empty? && defined?(Etc)
  argv = user.empty? ? ['ps', '-o', 'pid=,pcpu=,pmem=,args='] : ['ps', '-u', user, '-o', 'pid=,pcpu=,pmem=,args=']
  stdout, = capture_with_drop(config, argv, nil, 5)
  processes = stdout.lines.map(&:strip).reject(&:empty?).first(200).map do |line|
    if (m = line.match(/\A(\d+)\s+(\S+)\s+(\S+)\s+(.*)\z/))
      { pid: m[1].to_i, cpu: m[2], mem: m[3], command: m[4][0, 300] }
    else
      { pid: nil, cpu: '', mem: '', command: line[0, 300] }
    end
  end
  out = { user: user.empty? ? 'current' : user, count: processes.length, processes: processes }
  if drop
    out[:note] = "Filtered to effective user \"#{user}\" because Fik is running as root with noRoot enabled. Pass --allow-root to inspect all host processes."
  end
  out
rescue StandardError
  { user: 'current', count: 0, processes: [] }
end

def run_cron_list(config)
  return { entries: [], note: 'crontab command is not available on this host.' } unless which('crontab')

  stdout, stderr, status, = capture_with_drop(config, ['crontab', '-l'], nil, 5)
  unless status&.success?
    return { entries: [], note: 'No crontab configured for this user.' } if stderr.match?(/no crontab/i)

    raise(stderr.strip.empty? ? 'crontab failed' : stderr.strip)
  end
  { entries: stdout.lines.map(&:rstrip).reject { |l| l.strip.empty? }, note: nil }
end

def run_fs_delete(config, rel_path, recursive = false, dropped = false)
  raise 'Server is running in --read-only mode.' if config[:read_only]
  raise 'Missing required "path" string.' unless rel_path.is_a?(String) && !rel_path.strip.empty?
  if !dropped && get_drop_ids_if_needed(config)
    return run_fs_op_as_dropped(config) { run_fs_delete(config, rel_path, recursive, true) }
  end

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
  if !File.exist?('/usr/bin/uapi') && !which('uapi')
    raise 'cPanel UAPI ("uapi") is not available on this host (not a cPanel environment or "uapi" is not in PATH).'
  end
  begin
    stdout, stderr, status, = capture_with_drop(config, argv, config[:home], 20)
  rescue Errno::ENOENT
    raise 'cPanel UAPI ("uapi") is not available on this host (not a cPanel environment or "uapi" is not in PATH).'
  end
  parsed = begin
    JSON.parse(stdout)
  rescue StandardError
    stdout[0, MAX_SHELL_OUTPUT]
  end
  res = { ok: status&.success? == true, result: parsed }
  res[:stderr] = stderr.strip[0, MAX_SHELL_OUTPUT] unless stderr.strip.empty?
  res
end

def run_shell_exec(config, command, rel_cwd = '.', timeout_ms = 30_000)
  raise 'shell_exec is disabled in the current mode.' if config[:read_only] || config[:no_shell]
  raise 'Missing required "command" string.' unless command.is_a?(String) && !command.strip.empty?
  raise 'Command exceeds 4000 character limit.' if command.length > 4000

  policy_err = check_shell_policy(config, command)
  raise policy_err unless policy_err.empty?

  _, cwd = resolve_confined_path(config[:home], rel_cwd || '.')
  clamped_sec = [[timeout_ms.to_i, 1000].max, 60_000].min / 1000.0
  stdout, stderr, status, timed_out = capture_with_drop(config, ['/bin/sh', '-c', command], cwd, clamped_sec)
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
  when 'proc_list' then run_proc_list(config)
  when 'cron_list' then run_cron_list(config)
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

def start_tunnel_attempt(cf_bin, local_port, extra_args, timeout_sec)
  # Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
  # hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
  File.open(TUNNEL_LOG_FILE, 'w') { |f| f.chmod(0o600) }
  pid = spawn(cf_bin, 'tunnel', '--no-autoupdate', *extra_args, '--url', "http://127.0.0.1:#{local_port}",
              in: '/dev/null', out: [TUNNEL_LOG_FILE, 'a'], err: %i[child out], pgroup: true)
  Process.detach(pid)

  deadline = Time.now + timeout_sec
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
  sleep 0.25
  tail = read_log_tail(TUNNEL_LOG_FILE)
  raise "Timed out waiting for Cloudflare tunnel URL. Check ~/.fik/tunnel.log#{tail.empty? ? '' : "\n#{tail}"}"
end

def start_tunnel(cf_bin, local_port)
  start_tunnel_attempt(cf_bin, local_port, [], 30)
rescue RuntimeError => e
  puts '[fik] Tunnel timed out or failed on default protocol; retrying with --protocol http2...'
  begin
    start_tunnel_attempt(cf_bin, local_port, ['--protocol', 'http2'], 45)
  rescue RuntimeError => e2
    first_line = e.message.to_s.lines.first.to_s.strip
    raise "#{e2.message}\n(First attempt: #{first_line})"
  end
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
  child_args = [RbConfig.ruby, File.expand_path(__FILE__), 'start', '--bg-child', '--port', flags[:port].to_s, '--home', flags[:home], '--max-lifetime', flags[:max_lifetime_min].to_s]
  child_args << (flags[:read_only] ? '--read-only' : '--allow-write')
  child_args << '--no-shell' if flags[:no_shell]
  child_args << (flags[:no_sudo] ? '--no-sudo' : '--allow-sudo')
  child_args << (flags[:no_root] ? '--no-root' : '--allow-root')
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
      bg_now = read_bg_status
      display_st = st.dup
      if bg_now && bg_now['uiPassword']
        display_st['uiPassword'] = bg_now.delete('uiPassword')
        write_bg_status(bg_now)
      end
      print_banner(display_st)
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
  puts "Web UI:   #{state['uiUrl'] || "#{state['tunnelUrl']}/"}  (if NXDOMAIN: use 1.1.1.1 DNS or wait ~60s)"
  puts "Password: #{state['uiPassword']}  (expires in 5m; must change on first login, min 6 chars)" if state['uiPassword']
  puts "MCP URL:  #{state['mcpUrl']}"
  puts "API URL:  #{state['apiUrl']}"
  puts "API Key:  #{state['apiKey']}"
  puts "Header:   Authorization: Bearer #{state['apiKey']}"
  puts "Mode:     #{state['mode']}  |  Root: #{state['home']}"
  perms = state['permissions'] || {}
  if running_as_root? && perms['noRoot'] != false && perms['readOnly'] == false
    drop = resolve_unprivileged_ids
    unless dir_writable_by_ids?(state['home'].to_s, drop[:uid], drop[:gid])
      puts "Warning:  Host root #{state['home']} is not writable by #{drop[:user]} (fs_write/fs_patch/fs_delete will fail with EACCES). Pass --home <writable-dir> or use --read-only."
    end
  end
  puts "Expires:  #{state['expiresAt']}  (max session lifetime)" if state['expiresAt']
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

def append_audit_log(status, duration_ms, method, pathname, detail, ip, meta = '')
  ensure_dirs
  ts = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ')
  suffix = meta.to_s.empty? ? '' : " #{meta}"
  line = "#{ts} #{status} #{duration_ms}ms #{sanitize_log_token(method, 12)} #{sanitize_log_token(pathname, 120)} #{sanitize_log_token(detail, 80)} #{sanitize_log_token(ip, 64)}#{suffix}\n"
  File.open(AUDIT_LOG_FILE, File::WRONLY | File::CREAT | File::APPEND, 0o600) { |f| f.write(line) }
rescue StandardError
  nil
end

def clear_audit_logs(runtime)
  runtime[:mutex].synchronize { runtime[:activity] = [] }
  ensure_dirs
  File.open(AUDIT_LOG_FILE, File::WRONLY | File::CREAT | File::TRUNC, 0o600) { |_f| nil }
rescue StandardError
  nil
end

def summarize_command_detail(tool_or_path, args)
  return '' unless args.is_a?(Hash)

  if ['shell_exec', '/api/v1/shell/exec'].include?(tool_or_path)
    cmd = args['command']
    return cmd.is_a?(String) ? cmd.gsub(/[\r\n]+/, ' ')[0, 240] : ''
  end
  if %w[fs_write fs_read fs_patch fs_delete fs_list log_tail /api/v1/logs/tail].include?(tool_or_path) || tool_or_path.to_s.start_with?('/api/v1/fs/')
    q = args['query'].is_a?(String) ? "query=\"#{args['query']}\" " : ''
    p = args['path'].is_a?(String) ? args['path'] : ''
    return (q + p).strip[0, 200]
  end
  if ['cpanel_uapi', '/api/v1/cpanel/uapi'].include?(tool_or_path)
    m = args['module'].is_a?(String) ? args['module'] : ''
    f = args['func'].is_a?(String) ? args['func'] : ''
    return (m.empty? && f.empty?) ? '' : "#{m}.#{f}"
  end
  ''
end

def render_web_ui_html
  <<~'HTML'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>fik Control Panel</title>
<style>
  *,*::before,*::after{box-sizing:border-box}
  html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
  body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;font-size:13px;line-height:1.5}
  .hidden{display:none!important}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace}
  .num{font-variant-numeric:tabular-nums}

  /* Buttons & Inputs */
  button{appearance:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:7px 14px;border-radius:6px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-family:inherit;font-size:12px;font-weight:500;line-height:1.25;cursor:pointer;white-space:nowrap;flex-shrink:0;transition:background-color .12s ease,border-color .12s ease,color .12s ease}
  button:hover:not(:disabled){background:#f8fafc;border-color:#94a3b8}
  button:focus-visible,input:focus-visible{outline:2px solid #0f172a;outline-offset:2px}
  button.primary{background:#0f172a;color:#fff;border-color:#0f172a}
  button.primary:hover:not(:disabled){background:#1e293b;border-color:#1e293b}
  button:disabled{opacity:.45;cursor:not-allowed}
  input[type=password],input[type=text]{width:100%;height:38px;padding:0 12px;border:1px solid #cbd5e1;border-radius:6px;font-family:inherit;font-size:13px;background:#fff;color:#0f172a;transition:border-color .12s ease}
  input[type=password]::placeholder,input[type=text]::placeholder{color:#94a3b8}
  input[type=password]:hover,input[type=text]:hover{border-color:#94a3b8}

  /* Feedback messages */
  .msg{font-size:12px;line-height:1.4;margin-top:10px;min-height:17px;color:#047857}
  .msg:empty{margin-top:0;min-height:0}
  .msg.err{color:#991b1b}

  /* Login screen */
  .login-shell{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px 16px}
  .login-brand{display:flex;align-items:baseline;gap:8px;margin-bottom:18px;font-size:14px}
  .login-brand strong{font-size:17px;font-weight:700;letter-spacing:-0.03em;color:#0f172a}
  .login-brand .sep{color:#cbd5e1}
  .login-brand span{color:#64748b;font-weight:500}
  .login-panel{width:100%;max-width:400px;background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:28px}
  .login-panel h1{margin:0;font-size:18px;font-weight:600;letter-spacing:-0.02em;color:#0f172a}
  .login-panel .lead{margin:6px 0 0;font-size:13px;color:#64748b;line-height:1.5}
  .login-form{margin-top:20px}
  .login-foot{max-width:400px;margin:16px 0 0;text-align:center;font-size:12px;color:#64748b;line-height:1.5}

  /* Form fields */
  .field{margin-bottom:12px}
  .field-label{display:flex;align-items:baseline;justify-content:space-between;gap:8px;margin-bottom:5px}
  .field-label label{font-size:12px;font-weight:500;color:#334155}
  .field-hint{font-size:11px;color:#64748b}
  .pw-divider{border-top:1px solid #e2e8f0;margin:14px 0 12px}

  /* App shell & top bar */
  .topbar{background:#fff;border-bottom:1px solid #e2e8f0}
  .topbar-inner{max-width:1120px;margin:0 auto;padding:14px 24px;display:flex;align-items:center;justify-content:space-between;gap:16px}
  .identity{min-width:0}
  .identity h1{margin:0;font-size:16px;font-weight:600;letter-spacing:-0.02em;color:#0f172a;line-height:1.3}
  .meta-line{margin-top:3px;font-size:12px;color:#64748b;line-height:1.5;display:flex;flex-wrap:wrap;gap:0 6px}
  .meta-item{white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis}
  .meta-sep{color:#cbd5e1;user-select:none}
  .topbar-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}
  .workspace{max-width:1120px;margin:0 auto;padding:24px}

  /* Notice banner (flat hairline, no thick left bar) */
  .notice{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:6px;padding:11px 14px;font-size:12px;line-height:1.45;margin-bottom:20px}
  .notice strong{font-weight:600;color:#78350f}

  /* Panels */
  .panel{background:#fff;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden}
  .panel-head{padding:16px 20px;border-bottom:1px solid #e2e8f0}
  .panel-head h2{margin:0;font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#0f172a;line-height:1.35}
  .panel-head p{margin:3px 0 0;font-size:12px;color:#64748b;line-height:1.45}
  .panel-body{padding:18px 20px}
  .panel-foot{padding:10px 20px;border-top:1px solid #f1f5f9;background:#fcfcfd;font-size:12px;color:#047857;min-height:38px;display:flex;align-items:center}
  .panel-foot.err{color:#991b1b}
  .panel-foot.empty{color:#64748b}

  /* Two-column layout */
  .grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:20px;align-items:stretch}
  #perm-card{display:flex;flex-direction:column}
  #perm-card .perm-list{flex:1 1 auto}

  /* Locked state (forced password change centers cleanly) */
  #app-view.is-locked .notice{max-width:460px;margin:20px auto 16px}
  #app-view.is-locked .grid{display:block;max-width:460px;margin:0 auto}
  #app-view.is-locked #pw-section{border-top:0}

  /* Permission rows with accessible CSS switches */
  .perm-list{margin:0;display:flex;flex-direction:column}
  .perm-row{flex:1 1 auto;display:flex;align-items:center;justify-content:space-between;gap:20px;padding:16px 20px;border-bottom:1px solid #f1f5f9;cursor:pointer;transition:background-color .1s ease}
  .perm-row:last-child{border-bottom:0}
  .perm-row:hover{background:#f8fafc}
  .perm-copy{min-width:0}
  .perm-title{display:block;font-size:13px;font-weight:500;color:#0f172a;line-height:1.35}
  .perm-desc{display:block;font-size:12px;color:#64748b;margin-top:2px;line-height:1.4}
  .switch-wrap{display:flex;align-items:center;gap:10px;flex-shrink:0}
  .switch-state{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:11px;font-weight:500;color:#64748b;min-width:24px;text-align:right}
  .perm-row:has(input:checked) .switch-state{color:#0f172a}
  input.switch{appearance:none;-webkit-appearance:none;position:relative;width:36px;height:20px;margin:0;border-radius:999px;background:#cbd5e1;border:1px solid transparent;cursor:pointer;flex-shrink:0;transition:background-color .14s ease}
  input.switch::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:transform .14s ease}
  input.switch:checked{background:#0f172a}
  input.switch:checked::after{transform:translateX(16px)}
  input.switch:focus-visible{outline:2px solid #0f172a;outline-offset:2px}

  /* Keepalive segmented control */
  .section-block{padding:16px 20px}
  .section-block + .section-block{border-top:1px solid #e2e8f0}
  .section-block h2{margin:0;font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#0f172a;line-height:1.35}
  .section-block .sub{margin:3px 0 0;font-size:12px;color:#64748b;line-height:1.45}
  .segmented{display:inline-flex;flex-wrap:wrap;gap:2px;padding:3px;margin-top:12px;background:#f1f5f9;border:1px solid #e2e8f0;border-radius:7px}
  .segmented button{border:1px solid transparent;background:transparent;color:#475569;padding:6px 11px;font-size:12px;font-weight:500;border-radius:5px}
  .segmented button:hover:not(:disabled):not(.active){background:#e2e8f0;border-color:transparent;color:#0f172a}
  .segmented button.active{background:#fff;color:#0f172a;border-color:#cbd5e1}
  .segmented button:disabled{opacity:.45;cursor:not-allowed}
  .ka-meta{margin-top:12px;font-size:12px;color:#64748b;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;line-height:1.5;overflow-wrap:anywhere}

  /* Logs section */
  .logs-panel{margin-top:20px}
  .logs-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 20px;border-bottom:1px solid #e2e8f0}
  .logs-title-row{display:flex;flex-wrap:wrap;align-items:baseline;gap:10px}
  .logs-title-row h2{margin:0;font-size:14px;font-weight:600;letter-spacing:-0.01em;color:#0f172a}
  .log-count{font-size:12px;color:#64748b;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums}
  .logs-head p{margin:3px 0 0;font-size:12px;color:#64748b}
  .logs-tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
  .logs-tools input[type=text]{width:200px;height:32px;padding:0 10px;font-size:12px}
  .segmented.compact{margin-top:0;padding:2px}
  .segmented.compact button{padding:4px 10px;font-size:12px}
  .logs-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:9px 20px;border-bottom:1px solid #e2e8f0;background:#fcfcfd}
  .logs-hint{font-size:12px;color:#64748b}
  .logs-actions{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
  .logs-actions button{padding:5px 10px;font-size:12px}
  .logs-msg{font-size:12px;color:#047857}
  .logs-msg.err{color:#991b1b}
  .confirm-group{display:inline-flex;align-items:center;gap:6px}
  button.danger{color:#991b1b;border-color:#fecaca;background:#fff}
  button.danger:hover:not(:disabled){background:#fef2f2;border-color:#f87171}
  button.danger-solid{background:#991b1b;color:#fff;border-color:#991b1b}
  button.danger-solid:hover:not(:disabled){background:#7f1d1d;border-color:#7f1d1d}
  .auto-toggle{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:#475569;padding:0 6px;cursor:pointer;user-select:none;white-space:nowrap}
  .auto-toggle input{margin:0;accent-color:#0f172a;cursor:pointer}
  .table-wrap{overflow-x:auto}
  table{width:100%;min-width:720px;border-collapse:collapse;font-size:12px}
  th{text-align:left;padding:9px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
  td{padding:10px 16px;border-bottom:1px solid #f1f5f9;vertical-align:top;color:#334155;line-height:1.45}
  tbody tr:last-child td{border-bottom:0}
  tbody tr.log-row{cursor:pointer}
  tbody tr.log-row:hover td{background:#f8fafc}
  tbody tr.log-row:focus-visible{outline:2px solid #0f172a;outline-offset:-2px}
  tbody tr.blocked td{background:#fef8f8}
  tbody tr.blocked:hover td{background:#fdf2f2}
  tbody tr.expanded td{background:#f8fafc;border-bottom-color:#e2e8f0}
  tbody tr.blocked.expanded td{background:#fdf2f2;border-bottom-color:#fecaca}
  tbody tr.detail-row td{background:#f8fafc;padding:12px 20px;border-bottom:1px solid #e2e8f0;cursor:default}
  tbody tr.detail-row:hover td{background:#f8fafc}
  .detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px 18px}
  .detail-item{min-width:0}
  .detail-wide{grid-column:1 / -1}
  .detail-label{display:block;font-size:11px;font-weight:600;color:#64748b;margin-bottom:2px}
  .detail-val{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12px;color:#0f172a;white-space:pre-wrap;word-break:break-word;display:block}
  .detail-val.err{color:#991b1b}
  th.r,td.r{text-align:right}
  td.time{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;color:#475569;white-space:nowrap}
  td.action{font-weight:500;color:#0f172a;white-space:nowrap}
  td.cmd{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;word-break:break-word;color:#0f172a;max-width:440px}
  .cmd-err{display:block;margin-top:2px;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;font-size:11px;color:#991b1b}
  td.status{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:500}
  td.status-ok{color:#047857}
  td.status-err{color:#991b1b;font-weight:600}
  td.dur{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;color:#64748b;white-space:nowrap}
  td.ip{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums;color:#64748b;white-space:nowrap}
  td.empty-cell{padding:36px 20px;text-align:center;color:#64748b}
  .empty-title{display:block;font-size:13px;font-weight:500;color:#334155;margin-bottom:3px}
  .empty-sub{display:block;font-size:12px;color:#64748b}
  .empty-btn{margin-top:10px}
  .stopped-panel{max-width:480px;margin:40px auto;background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:28px;text-align:center}
  .stopped-panel h2{margin:0;font-size:17px;font-weight:600;color:#0f172a}
  .stopped-panel p{margin:8px 0 0;font-size:13px;color:#64748b;line-height:1.5}

  @media (prefers-reduced-motion:reduce){*{transition:none!important}}
  @media (max-width:860px){
    .grid{grid-template-columns:1fr}
    .topbar-inner{padding:14px 16px;flex-wrap:wrap}
    .topbar-actions{flex-wrap:wrap}
    .workspace{padding:16px}
    .logs-tools{width:100%}
    .logs-tools input[type=text]{flex:1 1 160px;width:auto}
  }
</style>
</head>
<body>
<div id="login-view" class="login-shell">
  <div class="login-brand">
    <strong>fik</strong><span class="sep">&middot;</span><span>Control Panel</span>
  </div>
  <div class="login-panel">
    <h1>Sign in</h1>
    <p class="lead">Enter the 6-digit startup code printed in your terminal or your custom password.</p>
    <form id="login-form" class="login-form">
      <div class="field">
        <div class="field-label">
          <label for="login-pass">Password</label>
        </div>
        <input id="login-pass" type="password" autocomplete="current-password" placeholder="Startup code or password" required />
      </div>
      <button class="primary" type="submit" style="width:100%;height:38px">Unlock</button>
      <div id="login-msg" class="msg err" role="alert"></div>
    </form>
  </div>
  <p class="login-foot">Startup codes expire 5 minutes after launch. Repeated failed attempts trigger a temporary lockout.</p>
</div>

<div id="app-view" class="hidden">
  <header class="topbar">
    <div class="topbar-inner">
      <div class="identity">
        <h1 id="title">fik</h1>
        <div id="meta" class="meta-line mono num"></div>
      </div>
      <div class="topbar-actions">
        <button id="refresh-all" type="button">Refresh</button>
        <span id="stop-wrap" class="confirm-group hidden">
          <button id="stop-btn" class="danger" type="button">Stop session</button>
          <button id="stop-confirm" class="danger-solid hidden" type="button">Confirm stop</button>
          <button id="stop-cancel" class="hidden" type="button">Cancel</button>
        </span>
        <button id="logout-btn" type="button">Sign out</button>
      </div>
    </div>
  </header>

  <main class="workspace">
    <div id="stopped-banner" class="stopped-panel hidden" role="status">
      <h2>Session stopped</h2>
      <p>The server, tunnel, and keepalive worker have been shut down. Run <span class="mono">start fik</span> in your terminal to open a new tunnel and startup code.</p>
    </div>

    <div id="pw-warn" class="notice hidden" role="status">
      <strong>Startup code accepted.</strong> Create your admin account to unlock permissions, keepalive controls, and request logs.
    </div>

    <div class="grid">
      <section id="perm-card" class="panel" aria-labelledby="perm-heading">
        <div class="panel-head">
          <h2 id="perm-heading">Agent permissions</h2>
          <p>Enforced immediately on incoming MCP and REST API requests.</p>
        </div>
        <div class="perm-list">
          <label class="perm-row" for="perm-readOnly">
            <span class="perm-copy">
              <span class="perm-title">Read-only</span>
              <span class="perm-desc">Block file edits, deletes, cPanel mutations, and shell execution</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-readOnly">Off</span>
              <input id="perm-readOnly" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
          <label class="perm-row" for="perm-noShell">
            <span class="perm-copy">
              <span class="perm-title">No shell</span>
              <span class="perm-desc">Disable shell_exec completely while keeping scoped file tools</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-noShell">Off</span>
              <input id="perm-noShell" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
          <label class="perm-row" for="perm-noSudo">
            <span class="perm-copy">
              <span class="perm-title">No sudo</span>
              <span class="perm-desc">Block sudo, su, doas, pkexec, and visudo in shell commands</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-noSudo">Off</span>
              <input id="perm-noSudo" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
          <label class="perm-row" for="perm-noRoot">
            <span class="perm-copy">
              <span class="perm-title">No root</span>
              <span class="perm-desc">Drop OS privileges to nobody when running as root and block system paths</span>
            </span>
            <span class="switch-wrap">
              <span class="switch-state" id="state-noRoot">Off</span>
              <input id="perm-noRoot" class="switch" type="checkbox" role="switch" />
            </span>
          </label>
        </div>
        <div id="perm-msg" class="panel-foot empty" role="status">Changes apply to subsequent requests.</div>
      </section>

      <div class="panel">
        <section id="ka-section" class="section-block" aria-labelledby="ka-heading">
          <h2 id="ka-heading">Keepalive &amp; background</h2>
          <p class="sub">Keeps the session alive up to the maximum lifetime cap.</p>
          <div id="ka-buttons" class="segmented" role="group" aria-label="Keepalive mode">
            <button type="button" data-ka="off">Off</button>
            <button type="button" data-ka="ping">Ping 60s</button>
            <button type="button" data-ka="tmux">tmux</button>
            <button type="button" data-ka="screen">screen</button>
            <button type="button" data-ka="nohup">nohup</button>
          </div>
          <div id="ka-status" class="ka-meta num"></div>
          <div id="ka-msg" class="msg" role="status"></div>
        </section>

        <section id="pw-section" class="section-block" aria-labelledby="pw-heading">
          <h2 id="pw-heading">Change password</h2>
          <p id="pw-sub" class="sub">Stored as a salted SHA-256 hash in memory only.</p>
          <form id="pw-form" style="margin-top:14px">
            <div id="pw-name-field" class="field hidden">
              <div class="field-label">
                <label for="pw-name">1. Name</label>
                <span class="field-hint">Display only (not needed on login)</span>
              </div>
              <input id="pw-name" type="text" maxlength="48" autocomplete="name" placeholder="e.g. Andi" />
            </div>
            <div id="pw-cur-field" class="field">
              <div class="field-label">
                <label id="pw-cur-label" for="pw-cur">Current password</label>
                <span id="pw-cur-hint" class="field-hint">Verify identity</span>
              </div>
              <input id="pw-cur" type="password" autocomplete="current-password" placeholder="Enter current password" />
            </div>
            <div id="pw-divider" class="pw-divider" aria-hidden="true"></div>
            <div class="field">
              <div class="field-label">
                <label id="pw-new-label" for="pw-new">New password</label>
                <span class="field-hint">Minimum 6 characters</span>
              </div>
              <input id="pw-new" type="password" autocomplete="new-password" minlength="6" placeholder="Choose a new password" required />
            </div>
            <div class="field">
              <div class="field-label">
                <label id="pw-confirm-label" for="pw-confirm">Confirm new password</label>
              </div>
              <input id="pw-confirm" type="password" autocomplete="new-password" minlength="6" placeholder="Re-enter new password" required />
            </div>
            <button id="pw-submit" class="primary" type="submit">Update password</button>
            <div id="pw-msg" class="msg" role="status"></div>
          </form>
        </section>
      </div>
    </div>

    <section id="logs-card" class="panel logs-panel" aria-labelledby="logs-heading">
      <div class="logs-head">
        <div>
          <div class="logs-title-row">
            <h2 id="logs-heading">Request &amp; command log</h2>
            <span id="log-count" class="log-count"></span>
          </div>
          <p>UTC timestamp, action, command or path sent by the agent, HTTP status, duration, and client IP. <span id="log-updated" class="num"></span></p>
        </div>
        <div class="logs-tools">
          <div id="log-status-filter" class="segmented compact" role="group" aria-label="Filter by status">
            <button type="button" data-status="all" class="active" aria-pressed="true">All</button>
            <button type="button" data-status="blocked" aria-pressed="false">Blocked</button>
            <button type="button" data-status="ok" aria-pressed="false">OK</button>
          </div>
          <input id="log-filter" type="text" placeholder="Filter action, command, IP..." aria-label="Filter logs" />
          <label class="auto-toggle" for="auto-refresh"><input id="auto-refresh" type="checkbox" checked />Auto-refresh</label>
          <button id="logs-refresh" type="button">Reload</button>
        </div>
      </div>
      <div class="logs-bar">
        <span class="logs-hint">Click any row to inspect full details.</span>
        <div class="logs-actions">
          <span id="logs-msg" class="logs-msg" role="status"></span>
          <button id="export-csv" type="button">Export CSV</button>
          <button id="export-json" type="button">Export JSON</button>
          <span id="clear-wrap" class="confirm-group">
            <button id="clear-btn" class="danger" type="button">Clear logs</button>
            <button id="clear-confirm" class="danger-solid hidden" type="button">Confirm clear</button>
            <button id="clear-cancel" class="hidden" type="button">Cancel</button>
          </span>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Action</th>
              <th>Command / path</th>
              <th class="r">Status</th>
              <th class="r">Duration</th>
              <th>Client IP</th>
            </tr>
          </thead>
          <tbody id="logs-body">
            <tr><td colspan="6" class="empty-cell"><span class="empty-title">No requests recorded yet</span><span class="empty-sub">Incoming MCP and REST API calls appear here automatically.</span></td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>
</div>

<script>
(function(){
  let csrf = '';
  let allLogs = [];
  let statusFilter = 'all';
  let expandedKey = '';
  let confirmState = 'none';
  let isSetupMode = false;
  let stopped = false;
  let timer = null;
  const PERM_KEYS = ['readOnly', 'noShell', 'noSudo', 'noRoot'];
  const $ = (id) => document.getElementById(id);

  function setMsg(id, text, isErr) {
    const el = $(id);
    if (!el) return;
    if (id === 'perm-msg') {
      el.textContent = text || 'Changes apply to subsequent requests.';
      el.className = 'panel-foot' + (text ? (isErr ? ' err' : '') : ' empty');
      return;
    }
    if (id === 'logs-msg') {
      el.textContent = text || '';
      el.className = 'logs-msg' + (isErr ? ' err' : '');
      return;
    }
    el.textContent = text || '';
    el.className = 'msg' + (isErr ? ' err' : '');
  }

  function setConfirmState(next) {
    confirmState = next;
    const isStop = next === 'stop';
    const isClear = next === 'clear';
    $('stop-btn').classList.toggle('hidden', isStop);
    $('stop-confirm').classList.toggle('hidden', !isStop);
    $('stop-cancel').classList.toggle('hidden', !isStop);
    $('clear-btn').classList.toggle('hidden', isClear);
    $('clear-confirm').classList.toggle('hidden', !isClear);
    $('clear-cancel').classList.toggle('hidden', !isClear);
  }

  function syncSwitchLabels() {
    for (const k of PERM_KEYS) {
      const box = $('perm-' + k);
      const lbl = $('state-' + k);
      if (box && lbl) lbl.textContent = box.checked ? 'On' : 'Off';
    }
  }

  function formatUtcTime(raw) {
    if (!raw) return '-';
    const s = String(raw);
    if (s.length >= 19 && s.charAt(10) === 'T') {
      return s.slice(0, 10) + ' ' + s.slice(11, 19);
    }
    return s;
  }

  function entryKey(e) {
    return [e.time || '', e.action || e.method || '', e.command || '', String(e.status || ''), e.ip || '', String(e.durationMs || '')].join('|');
  }

  function getFilteredLogs() {
    const q = $('log-filter').value.trim().toLowerCase();
    return allLogs.filter((e) => {
      const isBad = !!(e.blocked || e.status >= 400);
      if (statusFilter === 'blocked' && !isBad) return false;
      if (statusFilter === 'ok' && isBad) return false;
      if (!q) return true;
      return (e.time + ' ' + e.action + ' ' + e.command + ' ' + e.ip + ' ' + (e.error || '')).toLowerCase().includes(q);
    });
  }

  function csvCell(v) {
    let s = String(v == null ? '' : v);
    const ch = s.charAt(0);
    const code = s.length ? s.charCodeAt(0) : 0;
    if (ch === '=' || ch === '+' || ch === '-' || ch === '@' || code === 9 || code === 13) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => { URL.revokeObjectURL(url); }, 1000);
  }

  async function api(path, opts) {
    const o = Object.assign({ headers: {}, credentials: 'same-origin' }, opts || {});
    if (o.body && typeof o.body === 'object') {
      o.headers['Content-Type'] = 'application/json';
      o.body = JSON.stringify(o.body);
    }
    if (csrf && o.method && o.method !== 'GET') {
      o.headers['X-FIK-CSRF'] = csrf;
    }
    try {
      const r = await fetch(path, o);
      const data = await r.json().catch(() => ({}));
      return { ok: r.ok, status: r.status, data };
    } catch {
      return { ok: false, status: 0, data: { error: 'Network error. Check your tunnel connection and try again.' } };
    }
  }

  function showLogin() {
    stopped = false;
    setConfirmState('none');
    $('login-view').classList.remove('hidden');
    $('app-view').classList.add('hidden');
    $('app-view').classList.remove('is-locked');
    $('stopped-banner').classList.add('hidden');
    if (timer) { clearInterval(timer); timer = null; }
  }

  function showStopped() {
    stopped = true;
    setConfirmState('none');
    if (timer) { clearInterval(timer); timer = null; }
    $('pw-warn').classList.add('hidden');
    $('perm-card').classList.add('hidden');
    $('ka-section').classList.add('hidden');
    $('logs-card').classList.add('hidden');
    $('stop-wrap').classList.add('hidden');
    $('refresh-all').disabled = true;
    const grid = document.querySelector('.grid');
    if (grid) grid.classList.add('hidden');
    $('stopped-banner').classList.remove('hidden');
  }

  function showApp(state) {
    if (stopped) return;
    csrf = state.csrf || csrf;
    const mustChange = !!state.mustChangePassword;
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    $('app-view').classList.toggle('is-locked', mustChange);
    $('stopped-banner').classList.add('hidden');
    const grid = document.querySelector('.grid');
    if (grid) grid.classList.remove('hidden');
    $('refresh-all').disabled = false;
    $('title').textContent = 'fik v' + state.version + ' · ' + state.mode;
    const metaParts = [];
    if (state.adminName) metaParts.push('Admin: ' + state.adminName);
    metaParts.push('Root: ' + state.home);
    metaParts.push('MCP: ' + (state.mcpUrl || '/mcp'));
    if (state.effectiveUser) metaParts.push('OS user: ' + state.effectiveUser);
    else if (state.privilegesDropped) metaParts.push('OS user: nobody');
    if (state.expiresAt) metaParts.push('Expires: ' + formatUtcTime(state.expiresAt) + ' UTC');
    const metaEl = $('meta');
    metaEl.textContent = '';
    metaParts.forEach((part, idx) => {
      if (idx > 0) {
        const sep = document.createElement('span');
        sep.className = 'meta-sep';
        sep.setAttribute('aria-hidden', 'true');
        sep.textContent = '·';
        metaEl.appendChild(sep);
      }
      const sp = document.createElement('span');
      sp.className = 'meta-item';
      sp.textContent = part;
      metaEl.appendChild(sp);
    });
    isSetupMode = mustChange;
    $('pw-warn').classList.toggle('hidden', !mustChange);
    $('perm-card').classList.toggle('hidden', mustChange);
    $('ka-section').classList.toggle('hidden', mustChange);
    $('logs-card').classList.toggle('hidden', mustChange);
    $('stop-wrap').classList.toggle('hidden', mustChange);
    $('pw-name-field').classList.toggle('hidden', !mustChange);
    $('pw-name').required = mustChange;
    $('pw-cur-field').classList.toggle('hidden', mustChange);
    $('pw-cur').required = !mustChange;
    $('pw-divider').classList.toggle('hidden', mustChange);
    $('pw-heading').textContent = mustChange ? 'Create admin account' : 'Change password';
    $('pw-sub').textContent = mustChange
      ? 'Name is for display only — sign in later using your password.'
      : 'Stored as a salted SHA-256 hash in memory only.';
    $('pw-new-label').textContent = mustChange ? '2. Password' : 'New password';
    $('pw-confirm-label').textContent = mustChange ? '3. Confirm password' : 'Confirm new password';
    $('pw-new').placeholder = mustChange ? 'Choose a password' : 'Choose a new password';
    $('pw-confirm').placeholder = mustChange ? 'Re-enter password' : 'Re-enter new password';
    $('pw-submit').textContent = mustChange ? 'Create account & unlock' : 'Update password';
    for (const k of PERM_KEYS) {
      $('perm-' + k).checked = !!(state.permissions && state.permissions[k]);
    }
    syncSwitchLabels();
    const ka = state.keepalive || {};
    const avail = ka.available || {};
    for (const btn of $('ka-buttons').querySelectorAll('button')) {
      const m = btn.getAttribute('data-ka');
      btn.classList.toggle('active', (ka.mode || 'off') === m);
      btn.setAttribute('aria-pressed', (ka.mode || 'off') === m ? 'true' : 'false');
      if (m === 'tmux' || m === 'screen' || m === 'nohup') {
        btn.disabled = !avail[m];
        btn.title = avail[m] ? 'Available on host' : m + ' is not installed on this host';
      }
    }
    const parts = ['Active: ' + (ka.mode || 'off')];
    if (ka.pid) parts.push('PID ' + ka.pid);
    if (ka.lastPingAt) parts.push('Last ping: ' + formatUtcTime(ka.lastPingAt));
    if (typeof ka.pingCount === 'number' && ka.pingCount > 0) parts.push(ka.pingCount + ' pings');
    if (typeof state.remainingSec === 'number') {
      const mins = Math.max(0, Math.floor(state.remainingSec / 60));
      const h = Math.floor(mins / 60);
      const m = mins % 60;
      parts.push('Time left: ' + (h > 0 ? h + 'h ' + m + 'm' : m + 'm'));
    }
    $('ka-status').textContent = parts.join(' · ');
    if (!mustChange && !timer && $('auto-refresh').checked) {
      timer = setInterval(() => { loadLogs(); }, 3000);
    } else if (mustChange && timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  function addDetailItem(grid, label, value, isWide, isErr) {
    const wrap = document.createElement('div');
    wrap.className = 'detail-item' + (isWide ? ' detail-wide' : '');
    const lbl = document.createElement('span');
    lbl.className = 'detail-label';
    lbl.textContent = label;
    const val = document.createElement('span');
    val.className = 'detail-val' + (isErr ? ' err' : '');
    val.textContent = value;
    wrap.appendChild(lbl);
    wrap.appendChild(val);
    grid.appendChild(wrap);
  }

  function renderLogs() {
    const q = $('log-filter').value.trim();
    const rows = getFilteredLogs();
    const blockedCount = rows.filter((e) => e.blocked || e.status >= 400).length;
    const countEl = $('log-count');
    if (countEl) {
      if (!allLogs.length) {
        countEl.textContent = '';
      } else {
        const label = rows.length === 1 ? '1 entry' : rows.length + ' entries';
        countEl.textContent = blockedCount > 0 ? label + ' · ' + blockedCount + ' blocked' : label;
      }
    }
    $('export-csv').disabled = !rows.length;
    $('export-json').disabled = !rows.length;
    $('clear-btn').disabled = !allLogs.length;
    const tb = $('logs-body');
    tb.textContent = '';
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'empty-cell';
      const title = document.createElement('span');
      title.className = 'empty-title';
      const hasFilter = !!(q || statusFilter !== 'all');
      title.textContent = hasFilter ? 'No requests match the active filters' : 'No requests recorded yet';
      const sub = document.createElement('span');
      sub.className = 'empty-sub';
      sub.textContent = hasFilter ? 'Reset filters to see all recorded requests.' : 'Incoming MCP and REST API calls appear here automatically.';
      td.appendChild(title);
      td.appendChild(sub);
      if (hasFilter) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'empty-btn';
        btn.textContent = 'Clear filters';
        btn.addEventListener('click', () => {
          $('log-filter').value = '';
          statusFilter = 'all';
          for (const b of $('log-status-filter').querySelectorAll('button')) {
            const active = b.getAttribute('data-status') === 'all';
            b.classList.toggle('active', active);
            b.setAttribute('aria-pressed', active ? 'true' : 'false');
          }
          renderLogs();
        });
        td.appendChild(btn);
      }
      tr.appendChild(td);
      tb.appendChild(tr);
      return;
    }
    for (const e of rows) {
      const key = entryKey(e);
      const isExpanded = expandedKey === key;
      const isBad = !!(e.blocked || e.status >= 400);
      const tr = document.createElement('tr');
      tr.className = 'log-row' + (isBad ? ' blocked' : '') + (isExpanded ? ' expanded' : '');
      tr.tabIndex = 0;
      tr.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');

      const toggleRow = () => {
        expandedKey = expandedKey === key ? '' : key;
        renderLogs();
      };
      tr.addEventListener('click', toggleRow);
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          toggleRow();
        }
      });

      const tdTime = document.createElement('td');
      tdTime.className = 'time';
      tdTime.textContent = formatUtcTime(e.time);
      if (e.time) tdTime.title = String(e.time);
      tr.appendChild(tdTime);

      const tdAction = document.createElement('td');
      tdAction.className = 'action';
      tdAction.textContent = e.action || e.method || '-';
      tr.appendChild(tdAction);

      const tdCmd = document.createElement('td');
      tdCmd.className = 'cmd';
      tdCmd.appendChild(document.createTextNode(e.command || '-'));
      if (e.error) {
        const errSpan = document.createElement('span');
        errSpan.className = 'cmd-err';
        errSpan.textContent = e.error;
        tdCmd.appendChild(errSpan);
      }
      tr.appendChild(tdCmd);

      const tdStatus = document.createElement('td');
      tdStatus.className = 'r status ' + (isBad ? 'status-err' : 'status-ok');
      const code = e.status ? String(e.status) : '-';
      tdStatus.textContent = e.blocked ? code + ' Blocked' : code;
      tr.appendChild(tdStatus);

      const tdDur = document.createElement('td');
      tdDur.className = 'r dur';
      tdDur.textContent = e.durationMs !== undefined ? e.durationMs + 'ms' : '-';
      tr.appendChild(tdDur);

      const tdIp = document.createElement('td');
      tdIp.className = 'ip';
      tdIp.textContent = e.ip || '-';
      tr.appendChild(tdIp);

      tb.appendChild(tr);

      if (isExpanded) {
        const dtr = document.createElement('tr');
        dtr.className = 'detail-row';
        const dtd = document.createElement('td');
        dtd.colSpan = 6;
        const grid = document.createElement('div');
        grid.className = 'detail-grid';
        addDetailItem(grid, 'Raw Timestamp (UTC)', e.time || '-', false, false);
        addDetailItem(grid, 'Action / Method', (e.action || e.method || '-') + (e.method && e.action && e.action !== e.method ? ' (' + e.method + ')' : ''), false, false);
        addDetailItem(grid, 'HTTP Status', e.blocked ? code + ' (Blocked)' : code, false, isBad);
        addDetailItem(grid, 'Duration', e.durationMs !== undefined ? e.durationMs + 'ms' : '-', false, false);
        addDetailItem(grid, 'Client IP', e.ip || '-', false, false);
        addDetailItem(grid, 'Mode', e.mode || '-', false, false);
        addDetailItem(grid, 'Host Root', e.hostRoot || '-', false, false);
        addDetailItem(grid, 'Effective User', e.effectiveUser || '-', false, false);
        addDetailItem(grid, 'Command / Path', e.command || '-', true, false);
        if (e.error) {
          addDetailItem(grid, 'Error / Block Reason', e.error, true, true);
        }
        dtd.appendChild(grid);
        dtr.appendChild(dtd);
        tb.appendChild(dtr);
      }
    }
  }

  async function loadState() {
    if (stopped) return false;
    const r = await api('/ui/api/state');
    if (r.status === 401) { showLogin(); return false; }
    if (r.ok && r.data.ok) { showApp(r.data); return true; }
    return false;
  }

  async function loadLogs() {
    if (stopped) return;
    const r = await api('/ui/api/logs?limit=150');
    if (r.status === 401) { showLogin(); return; }
    if (r.ok && Array.isArray(r.data.entries)) {
      allLogs = r.data.entries;
      const now = new Date().toISOString().slice(11, 19);
      const upd = $('log-updated');
      if (upd) upd.textContent = '· Updated ' + now + ' UTC';
      renderLogs();
    }
  }

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && confirmState !== 'none') {
      setConfirmState('none');
    }
  });

  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('login-form').querySelector('button[type="submit"]');
    if (btn) btn.disabled = true;
    setMsg('login-msg', '', true);
    const r = await api('/ui/api/login', { method: 'POST', body: { password: $('login-pass').value } });
    if (btn) btn.disabled = false;
    if (!r.ok) { setMsg('login-msg', r.data.error || 'Invalid password.', true); return; }
    $('login-pass').value = '';
    csrf = r.data.csrf || '';
    const loaded = await loadState();
    if (!loaded) {
      setMsg('login-msg', 'Signed in, but the session cookie was not saved. Open this HTTPS link directly in a browser tab with cookies enabled.', true);
      return;
    }
    if (!r.data.mustChangePassword) await loadLogs();
  });

  $('logout-btn').addEventListener('click', async () => {
    await api('/ui/api/logout', { method: 'POST' });
    csrf = '';
    showLogin();
  });

  $('stop-btn').addEventListener('click', () => setConfirmState('stop'));
  $('stop-cancel').addEventListener('click', () => setConfirmState('none'));
  $('stop-confirm').addEventListener('click', async () => {
    $('stop-confirm').disabled = true;
    const r = await api('/ui/api/stop', { method: 'POST' });
    $('stop-confirm').disabled = false;
    if (!r.ok) {
      setConfirmState('none');
      setMsg('perm-msg', r.data.error || 'Failed to stop session.', true);
      return;
    }
    showStopped();
  });

  $('clear-btn').addEventListener('click', () => setConfirmState('clear'));
  $('clear-cancel').addEventListener('click', () => setConfirmState('none'));
  $('clear-confirm').addEventListener('click', async () => {
    $('clear-confirm').disabled = true;
    const r = await api('/ui/api/logs/clear', { method: 'POST' });
    $('clear-confirm').disabled = false;
    setConfirmState('none');
    if (!r.ok) {
      setMsg('logs-msg', r.data.error || 'Failed to clear logs.', true);
      return;
    }
    allLogs = [];
    expandedKey = '';
    setMsg('logs-msg', 'Logs cleared.', false);
    renderLogs();
  });

  $('export-csv').addEventListener('click', () => {
    const rows = getFilteredLogs();
    if (!rows.length) return;
    const header = ['timestamp_utc', 'action', 'command_or_path', 'status', 'blocked', 'duration_ms', 'client_ip', 'mode', 'read_only', 'no_root', 'host_root', 'effective_user', 'error'];
    const lines = [header.join(',')];
    for (const e of rows) {
      lines.push([
        e.time || '',
        e.action || e.method || '',
        e.command || '',
        e.status || '',
        e.blocked ? 'true' : 'false',
        e.durationMs !== undefined ? e.durationMs : '',
        e.ip || '',
        e.mode || '',
        e.readOnly === undefined ? '' : (e.readOnly ? 'true' : 'false'),
        e.noRoot === undefined ? '' : (e.noRoot ? 'true' : 'false'),
        e.hostRoot || '',
        e.effectiveUser || '',
        e.error || '',
      ].map(csvCell).join(','));
    }
    const nl = String.fromCharCode(10);
    downloadFile('fik-audit-log.csv', lines.join(nl) + nl, 'text/csv;charset=utf-8');
    setMsg('logs-msg', 'Exported CSV.', false);
  });

  $('export-json').addEventListener('click', () => {
    const rows = getFilteredLogs();
    if (!rows.length) return;
    const nl = String.fromCharCode(10);
    downloadFile('fik-audit-log.json', JSON.stringify(rows, null, 2) + nl, 'application/json;charset=utf-8');
    setMsg('logs-msg', 'Exported JSON.', false);
  });

  for (const btn of $('log-status-filter').querySelectorAll('button')) {
    btn.addEventListener('click', () => {
      statusFilter = btn.getAttribute('data-status') || 'all';
      for (const b of $('log-status-filter').querySelectorAll('button')) {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      }
      renderLogs();
    });
  }

  $('refresh-all').addEventListener('click', async () => { const ok = await loadState(); if (ok && !$('app-view').classList.contains('is-locked')) await loadLogs(); });
  $('logs-refresh').addEventListener('click', loadLogs);
  $('log-filter').addEventListener('input', renderLogs);
  $('auto-refresh').addEventListener('change', (ev) => {
    if (ev.target.checked && !timer && !stopped) timer = setInterval(loadLogs, 3000);
    if (!ev.target.checked && timer) { clearInterval(timer); timer = null; }
  });

  for (const k of PERM_KEYS) {
    $('perm-' + k).addEventListener('change', async () => {
      syncSwitchLabels();
      const body = {
        readOnly: $('perm-readOnly').checked,
        noShell: $('perm-noShell').checked,
        noSudo: $('perm-noSudo').checked,
        noRoot: $('perm-noRoot').checked,
      };
      const r = await api('/ui/api/permissions', { method: 'POST', body });
      if (!r.ok) { setMsg('perm-msg', r.data.error || 'Failed to save permissions.', true); await loadState(); return; }
      setMsg('perm-msg', 'Permissions updated.', false);
      showApp(r.data);
    });
  }

  for (const btn of $('ka-buttons').querySelectorAll('button')) {
    btn.addEventListener('click', async () => {
      const mode = btn.getAttribute('data-ka');
      const r = await api('/ui/api/keepalive', { method: 'POST', body: { mode } });
      if (!r.ok) { setMsg('ka-msg', r.data.error || 'Failed to update keepalive.', true); return; }
      setMsg('ka-msg', 'Keepalive set to ' + mode + '.', false);
      showApp(r.data);
    });
  }

  $('pw-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const nw = $('pw-new').value;
    const conf = $('pw-confirm').value;
    if (nw.length < 6) { setMsg('pw-msg', 'New password must be at least 6 characters.', true); return; }
    if (nw !== conf) { setMsg('pw-msg', 'New passwords do not match.', true); return; }
    const payload = { newPassword: nw };
    if (isSetupMode) {
      const name = $('pw-name').value.trim();
      if (!name) { setMsg('pw-msg', 'Please enter a display name.', true); return; }
      payload.adminName = name;
    } else {
      payload.currentPassword = $('pw-cur').value;
    }
    const btn = $('pw-submit');
    if (btn) btn.disabled = true;
    const r = await api('/ui/api/password', { method: 'POST', body: payload });
    if (btn) btn.disabled = false;
    if (!r.ok) { setMsg('pw-msg', r.data.error || 'Failed to update password.', true); return; }
    $('pw-name').value = '';
    $('pw-cur').value = '';
    $('pw-new').value = '';
    $('pw-confirm').value = '';
    csrf = r.data.csrf || csrf;
    setMsg('pw-msg', isSetupMode ? 'Admin account created.' : 'Password updated.', false);
    const ok = await loadState();
    if (ok) await loadLogs();
  });

  loadState().then((ok) => { if (ok) loadLogs(); });
})();
</script>
</body>
</html>
  HTML
end

def send_html(res, status, html)
  res.status = status
  res['Content-Type'] = 'text/html; charset=utf-8'
  res['Cache-Control'] = 'no-store'
  res['X-Content-Type-Options'] = 'nosniff'
  res['X-Frame-Options'] = 'DENY'
  res['Referrer-Policy'] = 'no-referrer'
  res['Content-Security-Policy'] = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'"
  res.body = html
end

def detect_keepalive_tools
  { tmux: !which('tmux').nil?, screen: !which('screen').nil?, nohup: !which('nohup').nil? }
end

def stop_keepalive_worker(runtime)
  pid = nil
  runtime[:mutex].synchronize do
    runtime[:ka_stop] = true
    pid = runtime[:ka_pid]
    runtime[:ka_pid] = nil
    runtime[:ka_thread] = nil
  end
  kill_pid(pid) if pid
  begin
    p1 = spawn('tmux', 'kill-session', '-t', KA_SESSION_NAME, in: '/dev/null', out: '/dev/null', err: '/dev/null')
    Process.detach(p1)
  rescue StandardError
    nil
  end
  begin
    p2 = spawn('screen', '-S', KA_SESSION_NAME, '-X', 'quit', in: '/dev/null', out: '/dev/null', err: '/dev/null')
    Process.detach(p2)
  rescue StandardError
    nil
  end
end

def apply_keepalive_mode(runtime, port, mode)
  raise 'Invalid keepalive mode. Use off, ping, tmux, screen, or nohup.' unless %w[off ping tmux screen nohup].include?(mode)

  stop_keepalive_worker(runtime)
  runtime[:mutex].synchronize { runtime[:ka_mode] = 'off' }

  if mode == 'off'
    st = read_state
    if st
      st['keepalivePid'] = nil
      st['keepaliveMode'] = 'off'
      write_state(st)
    end
    return
  end

  if mode == 'ping'
    do_ping = lambda do
      begin
        Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/health"))
        runtime[:mutex].synchronize do
          runtime[:ka_last_ping_at] = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ')
          runtime[:ka_ping_count] += 1
        end
      rescue StandardError
        nil
      end
    end
    do_ping.call
    runtime[:mutex].synchronize { runtime[:ka_stop] = false; runtime[:ka_mode] = 'ping' }
    thr = Thread.new do
      loop do
        60.times do
          stopped = runtime[:mutex].synchronize { runtime[:ka_stop] }
          Thread.exit if stopped
          sleep 1
        end
        do_ping.call
      end
    end
    runtime[:mutex].synchronize { runtime[:ka_thread] = thr }
    st = read_state
    if st
      st['keepalivePid'] = nil
      st['keepaliveMode'] = 'ping'
      write_state(st)
    end
    return
  end

  avail = detect_keepalive_tools
  raise "#{mode} is not installed on this host." unless avail[mode.to_sym]

  ping_cmd = "while true; do curl -fsS --max-time 5 http://127.0.0.1:#{port}/health >/dev/null 2>&1 || true; sleep 60; done"
  pid = nil
  case mode
  when 'tmux'
    p = spawn('tmux', 'new-session', '-d', '-s', KA_SESSION_NAME, '--', 'sh', '-c', ping_cmd, in: '/dev/null', out: '/dev/null', err: '/dev/null', pgroup: true)
    Process.detach(p)
  when 'screen'
    p = spawn('screen', '-dmS', KA_SESSION_NAME, 'sh', '-c', ping_cmd, in: '/dev/null', out: '/dev/null', err: '/dev/null', pgroup: true)
    Process.detach(p)
  else
    p = spawn('nohup', 'sh', '-c', ping_cmd, in: '/dev/null', out: '/dev/null', err: '/dev/null', pgroup: true)
    pid = p
    Process.detach(p)
  end
  runtime[:mutex].synchronize do
    runtime[:ka_pid] = pid
    runtime[:ka_mode] = mode
    runtime[:ka_last_ping_at] = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ')
    runtime[:ka_ping_count] += 1
  end
  st = read_state
  if st
    st['keepalivePid'] = pid
    st['keepaliveMode'] = mode
    write_state(st)
  end
end

def build_ui_state_payload(config, runtime, csrf, must_change_password = false)
  st = read_state
  avail = detect_keepalive_tools
  now = Time.now.to_f
  is_root = running_as_root?
  runtime[:mutex].synchronize do
    exp = runtime[:session_expires_at]
    remaining_sec = exp ? [(exp - now).floor, 0].max : nil
    {
      ok: true,
      version: VERSION,
      mode: current_mode_label(config),
      permissions: {
        readOnly: config[:read_only] == true,
        noShell: config[:no_shell] == true,
        noSudo: config[:no_sudo] == true,
        noRoot: config[:no_root] == true
      },
      runningAsRoot: is_root,
      privilegesDropped: is_root && config[:no_root] == true,
      effectiveUser: effective_user(config),
      adminName: runtime[:admin_name].to_s,
      passwordChanged: runtime[:password_changed] == true,
      mustChangePassword: must_change_password == true,
      minPasswordLength: UI_MIN_PASSWORD_LEN,
      startupCodeExpiresAt: (!runtime[:password_changed] && runtime[:startup_code_expires_at].positive?) ? Time.at(runtime[:startup_code_expires_at]).utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ') : nil,
      expiresAt: exp ? Time.at(exp).utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ') : nil,
      remainingSec: remaining_sec,
      keepalive: {
        mode: runtime[:ka_mode],
        pid: runtime[:ka_pid],
        lastPingAt: runtime[:ka_last_ping_at],
        pingCount: runtime[:ka_ping_count],
        available: avail
      },
      home: config[:home],
      mcpUrl: st ? st['mcpUrl'].to_s : '',
      apiUrl: st ? st['apiUrl'].to_s : '',
      startedAt: st ? st['startedAt'].to_s : '',
      csrf: csrf.to_s
    }
  end
end

def record_activity(runtime, entry)
  runtime[:mutex].synchronize do
    runtime[:activity].unshift(entry)
    runtime[:activity].slice!(MAX_ACTIVITY_LOGS..) if runtime[:activity].length > MAX_ACTIVITY_LOGS
  end
end

def parse_args(argv)
  command = 'start'
  flags = {
    read_only: running_as_root?,
    no_shell: false,
    no_sudo: true,
    no_root: true,
    explicit_read_only: false,
    explicit_no_sudo: false,
    explicit_no_root: false,
    max_lifetime_min: DEFAULT_MAX_LIFETIME_MIN,
    no_tunnel: false,
    keepalive: false,
    background: false,
    bg_child: false,
    show_key: false,
    port: 0,
    explicit_home: false,
    home: Dir.home,
    key: '',
    log_target: 'audit',
    log_lines: 50
  }
  i = 0
  while i < argv.length
    tok = argv[i]
    case tok
    when 'start', 'stop', 'status', 'restart', 'doctor', 'logs', 'update', 'uninstall', 'help', 'serve', 'version' then command = tok
    when 'audit', 'server', 'tunnel', 'bg', 'fik'
      flags[:log_target] = tok if command == 'logs'
    when '--read-only'
      flags[:read_only] = true
      flags[:explicit_read_only] = true
    when '--allow-write'
      flags[:read_only] = false unless flags[:explicit_read_only]
    when '--no-shell' then flags[:no_shell] = true
    when '--no-sudo'
      flags[:no_sudo] = true
      flags[:explicit_no_sudo] = true
    when '--allow-sudo'
      flags[:no_sudo] = false unless flags[:explicit_no_sudo]
    when '--no-root'
      flags[:no_root] = true
      flags[:explicit_no_root] = true
    when '--allow-root'
      flags[:no_root] = false unless flags[:explicit_no_root]
    when '--max-lifetime'
      i += 1
      m = Integer(argv[i])
      raise "Invalid --max-lifetime value. Use 1-#{MAX_LIFETIME_LIMIT_MIN} minutes." if m < 1 || m > MAX_LIFETIME_LIMIT_MIN

      flags[:max_lifetime_min] = m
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
      flags[:explicit_home] = true
    when '--key'
      i += 1
      flags[:key] = argv[i]
    when '-h', '--help' then command = 'help'
    when '-v', '--version' then command = 'version'
    else raise "Unknown argument: #{tok}. Run \"fik help\" for usage."
    end
    i += 1
  end
  if !flags[:explicit_home] && %w[start restart serve].include?(command)
    flags[:home] = resolve_default_host_root(flags[:no_root], flags[:read_only])
  end
  [command, flags]
end

def run_serve(flags)
  api_key = ENV['FIK_API_KEY'].to_s.empty? ? flags[:key].to_s : ENV['FIK_API_KEY'].to_s
  raise 'Missing API key (expected FIK_API_KEY env or --key flag).' if api_key.empty?

  ui_password = ENV['FIK_UI_PASSWORD'].to_s.empty? ? generate_ui_password : ENV['FIK_UI_PASSWORD'].to_s
  salt = SecureRandom.hex(16)
  now_init = Time.now.to_f
  max_lifetime_sec = parse_max_lifetime_sec(flags)
  runtime = {
    mutex: Mutex.new,
    ui_salt: salt,
    ui_pass_hash: hash_ui_password(salt, ui_password),
    password_changed: false,
    admin_name: '',
    startup_code_expires_at: now_init + parse_startup_code_ttl_sec,
    session_started_at: now_init,
    session_expires_at: now_init + max_lifetime_sec,
    ui_sessions: {},
    fail_count: 0,
    lock_until: 0.0,
    last_fail_at: 0.0,
    activity: [],
    ka_mode: 'off',
    ka_stop: true,
    ka_thread: nil,
    ka_pid: nil,
    ka_last_ping_at: nil,
    ka_ping_count: 0,
    port: 0
  }
  config = { api_key: api_key, read_only: flags[:read_only], no_shell: flags[:no_shell], no_sudo: flags[:no_sudo], no_root: flags[:no_root], home: flags[:home] }
  server = WEBrick::HTTPServer.new(
    BindAddress: '127.0.0.1',
    Port: flags[:port],
    Logger: WEBrick::Log.new(File::NULL),
    AccessLog: []
  )
  server.mount_proc('/') do |req, res|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    detail = '-'
    cmd_summary = ''
    blocked_err = ''
    cf_ip = req['cf-connecting-ip'].to_s.strip
    xff = req['x-forwarded-for'].to_s.split(',').first.to_s.strip
    remote = req.peeraddr&.[](3).to_s
    ip = !cf_ip.empty? ? cf_ip : (!xff.empty? ? xff : remote)
    begin
      if runtime[:session_expires_at] && Time.now.to_f >= runtime[:session_expires_at]
        send_json(res, 410, { error: 'Session expired (maximum lifetime reached). Run start fik for a new session.' })
        next
      end
      if req.path == '/health' && req.request_method == 'GET'
        send_json(res, 200, { ok: true, service: 'fik' })
        next
      end
      if ['/', '/ui'].include?(req.path) && req.request_method == 'GET'
        send_html(res, 200, render_web_ui_html)
        next
      end
      if req.path.start_with?('/ui/api/')
        if verify_bearer(req, config[:api_key])
          send_json(res, 403, { error: 'Agent API key cannot access Web UI controls or change password.' })
          next
        end
        begin
          if req.path == '/ui/api/login' && req.request_method == 'POST'
            retry_after = check_global_lockout(runtime)
            if retry_after.positive?
              res['Retry-After'] = retry_after.to_s
              send_json(res, 429, { error: "Too many failed attempts. Locked for #{retry_after} seconds." })
              next
            end
            body = read_json_body(req)
            expired_startup = runtime[:mutex].synchronize do
              !runtime[:password_changed] && runtime[:startup_code_expires_at].positive? && Time.now.to_f > runtime[:startup_code_expires_at]
            end
            if expired_startup
              send_json(res, 401, { error: 'Startup password expired. Run start fik again to generate a new code.' })
              next
            end
            unless verify_ui_password(runtime, body['password'])
              record_global_auth_failure(runtime)
              lock_wait = check_global_lockout(runtime)
              if lock_wait.positive?
                res['Retry-After'] = lock_wait.to_s
                send_json(res, 429, { error: "Too many failed attempts. Locked for #{lock_wait} seconds." })
                next
              end
              send_json(res, 401, { error: 'Invalid password.' })
              next
            end
            reset_global_auth_failures(runtime)
            token = nil
            csrf = nil
            pw_changed = false
            must_change = false
            runtime[:mutex].synchronize do
              token = SecureRandom.hex(32)
              csrf = SecureRandom.hex(24)
              pw_changed = runtime[:password_changed] == true
              must_change = !pw_changed
              runtime[:ui_sessions][token] = { csrf: csrf, must_change_password: must_change, expires_at: Time.now.to_f + UI_SESSION_TTL_SEC }
            end
            secure = https_request?(req) ? '; Secure' : ''
            res['Set-Cookie'] = "fik_ui=#{token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400#{secure}"
            send_json(res, 200, { ok: true, csrf: csrf, passwordChanged: pw_changed, mustChangePassword: must_change })
            next
          end

          sess_pair = get_ui_session(req, runtime)
          unless sess_pair
            send_json(res, 401, { error: 'Authentication required.' })
            next
          end
          sess_token, sess = sess_pair

          if req.request_method == 'POST'
            hdr_csrf = req['X-FIK-CSRF'].to_s
            if hdr_csrf.empty? || !secure_equal?(hdr_csrf, sess[:csrf])
              send_json(res, 403, { error: 'Invalid CSRF token.' })
              next
            end
          end

          if [req.request_method, req.path] == ['POST', '/ui/api/logout']
            runtime[:mutex].synchronize { runtime[:ui_sessions].delete(sess_token) }
            secure = https_request?(req) ? '; Secure' : ''
            res['Set-Cookie'] = "fik_ui=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0#{secure}"
            send_json(res, 200, { ok: true })
            next
          end
          if [req.request_method, req.path] == ['GET', '/ui/api/state']
            send_json(res, 200, build_ui_state_payload(config, runtime, sess[:csrf], sess[:must_change_password] == true))
            next
          end
          if [req.request_method, req.path] == ['POST', '/ui/api/password']
            retry_after = check_global_lockout(runtime)
            if retry_after.positive?
              res['Retry-After'] = retry_after.to_s
              send_json(res, 429, { error: "Too many failed attempts. Locked for #{retry_after} seconds." })
              next
            end
            body = read_json_body(req)
            pw_changed_now = false
            cur_admin_name = ''
            runtime[:mutex].synchronize do
              pw_changed_now = runtime[:password_changed] == true
              cur_admin_name = runtime[:admin_name].to_s
            end
            can_skip_current = sess[:must_change_password] == true && !pw_changed_now && (!body.key?('currentPassword') || body['currentPassword'].nil?)
            unless can_skip_current
              unless verify_ui_password(runtime, body['currentPassword'])
                record_global_auth_failure(runtime)
                lock_wait = check_global_lockout(runtime)
                if lock_wait.positive?
                  res['Retry-After'] = lock_wait.to_s
                  send_json(res, 429, { error: "Too many failed attempts. Locked for #{lock_wait} seconds." })
                  next
                end
                send_json(res, 401, { error: 'Current password is incorrect.' })
                next
              end
            end
            next_pw = body['newPassword'].is_a?(String) ? body['newPassword'] : ''
            if next_pw.length < UI_MIN_PASSWORD_LEN || next_pw.length > 128
              send_json(res, 400, { error: "New password must be #{UI_MIN_PASSWORD_LEN}-128 characters." })
              next
            end
            next_admin_name = cur_admin_name.empty? ? 'admin' : cur_admin_name
            if body['adminName'].is_a?(String)
              cleaned_name = body['adminName'].gsub(/[\x00-\x1f\x7f]/, '').strip[0, 48]
              if cleaned_name.nil? || cleaned_name.empty?
                send_json(res, 400, { error: 'Display name cannot be empty.' })
                next
              end
              next_admin_name = cleaned_name
            end
            reset_global_auth_failures(runtime)
            new_csrf = SecureRandom.hex(24)
            runtime[:mutex].synchronize do
              new_salt = SecureRandom.hex(16)
              runtime[:ui_salt] = new_salt
              runtime[:ui_pass_hash] = hash_ui_password(new_salt, next_pw)
              runtime[:password_changed] = true
              runtime[:admin_name] = next_admin_name
              runtime[:startup_code_expires_at] = 0.0
              runtime[:ui_sessions].clear
              runtime[:ui_sessions][sess_token] = { csrf: new_csrf, must_change_password: false, expires_at: Time.now.to_f + UI_SESSION_TTL_SEC }
            end
            st = read_state
            if st
              st['uiPasswordChanged'] = true
              write_state(st)
            end
            send_json(res, 200, { ok: true, csrf: new_csrf, mustChangePassword: false, adminName: next_admin_name })
            next
          end

          if sess[:must_change_password]
            send_json(res, 403, { error: 'Password change required before accessing controls or logs.' })
            next
          end

          case [req.request_method, req.path]
          when ['GET', '/ui/api/logs']
            raw_limit = (req.query['limit'] || '100').to_i
            raw_limit = 100 if raw_limit <= 0
            limit = [raw_limit, MAX_ACTIVITY_LOGS].min
            entries = runtime[:mutex].synchronize { runtime[:activity].first(limit) }
            send_json(res, 200, { ok: true, entries: entries })
          when ['POST', '/ui/api/logs/clear']
            clear_audit_logs(runtime)
            send_json(res, 200, { ok: true, cleared: true })
          when ['POST', '/ui/api/stop']
            send_json(res, 200, { ok: true, stopping: true })
            stopper = runtime[:on_shutdown]
            if stopper
              Thread.new do
                sleep 0.15
                stopper.call('stopped-via-web-ui')
              end
            end
          when ['POST', '/ui/api/permissions']
            body = read_json_body(req)
            runtime[:mutex].synchronize do
              config[:read_only] = body['readOnly'] if [true, false].include?(body['readOnly'])
              config[:no_shell] = body['noShell'] if [true, false].include?(body['noShell'])
              config[:no_sudo] = body['noSudo'] if [true, false].include?(body['noSudo'])
              config[:no_root] = body['noRoot'] if [true, false].include?(body['noRoot'])
              st = read_state
              if st
                st['mode'] = current_mode_label(config)
                st['permissions'] = {
                  'readOnly' => config[:read_only] == true,
                  'noShell' => config[:no_shell] == true,
                  'noSudo' => config[:no_sudo] == true,
                  'noRoot' => config[:no_root] == true
                }
                write_state(st)
              end
            end
            send_json(res, 200, build_ui_state_payload(config, runtime, sess[:csrf], false))
          when ['POST', '/ui/api/keepalive']
            body = read_json_body(req)
            apply_keepalive_mode(runtime, runtime[:port], (body['mode'] || 'off').to_s)
            send_json(res, 200, build_ui_state_payload(config, runtime, sess[:csrf], false))
          else
            send_json(res, 404, { error: 'Not found.' })
          end
        rescue StandardError => e
          send_json(res, 400, { error: e.message })
        end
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
          if body['method'] == 'tools/call' && body['params'].is_a?(Hash) && body['params']['name'].is_a?(String)
            detail = "tools/call:#{body['params']['name']}"
            cmd_summary = summarize_command_detail(body['params']['name'], body['params']['arguments'])
          else
            detail = body['method']
          end
        end
        reply = handle_mcp_rpc(config, body)
        if reply.nil?
          res.status = 204
          res.body = ''
        else
          res_obj = reply[:result]
          if res_obj.is_a?(Hash) && res_obj[:isError] && res_obj[:content].is_a?(Array) && res_obj[:content][0].is_a?(Hash)
            blocked_err = res_obj[:content][0][:text].to_s[0, 140]
          end
          send_json(res, 200, reply)
        end
      when ['GET', '/api/v1/host/info'] then send_json(res, 200, run_host_info(config))
      when ['GET', '/api/v1/logs/tail']
        cmd_summary = summarize_command_detail(req.path, { 'path' => req.query['path'] || 'tunnel' })
        send_json(res, 200, run_log_tail(config, req.query['path'] || 'tunnel', req.query['lines'] || 50))
      when ['GET', '/api/v1/proc/list'] then send_json(res, 200, run_proc_list(config))
      when ['GET', '/api/v1/cron/list'] then send_json(res, 200, run_cron_list(config))
      when ['GET', '/api/v1/fs/list']
        cmd_summary = summarize_command_detail(req.path, { 'path' => req.query['path'] || '.' })
        send_json(res, 200, run_fs_list(config, req.query['path'] || '.'))
      when ['GET', '/api/v1/fs/search']
        content_flag = %w[true 1].include?(req.query['content'].to_s.downcase)
        cmd_summary = summarize_command_detail(req.path, { 'query' => req.query['query'].to_s, 'path' => req.query['path'] || '.' })
        send_json(res, 200, run_fs_search(config, req.query['query'].to_s, req.query['path'] || '.', content_flag, req.query['maxResults'] || 50))
      when ['GET', '/api/v1/fs/read']
        cmd_summary = summarize_command_detail(req.path, { 'path' => req.query['path'].to_s })
        send_json(res, 200, run_fs_read(config, req.query['path']))
      when ['POST', '/api/v1/fs/write']
        body = read_json_body(req)
        cmd_summary = summarize_command_detail(req.path, body)
        send_json(res, 200, run_fs_write(config, body['path'], body['content']))
      when ['POST', '/api/v1/fs/patch']
        body = read_json_body(req)
        cmd_summary = summarize_command_detail(req.path, body)
        send_json(res, 200, run_fs_patch(config, body['path'], body['search'], body['replace'], body['replaceAll'] == true))
      when ['DELETE', '/api/v1/fs/delete']
        body = read_json_body(req)
        rel = body['path'] || req.query['path']
        cmd_summary = summarize_command_detail(req.path, { 'path' => rel })
        send_json(res, 200, run_fs_delete(config, rel, body['recursive'] == true))
      when ['POST', '/api/v1/cpanel/uapi']
        body = read_json_body(req)
        cmd_summary = summarize_command_detail(req.path, body)
        send_json(res, 200, run_cpanel_uapi(config, body['module'], body['func'], body['args']))
      when ['POST', '/api/v1/shell/exec']
        body = read_json_body(req)
        cmd_summary = summarize_command_detail(req.path, body)
        send_json(res, 200, run_shell_exec(config, body['command'], body['cwd'] || '.', body['timeoutMs'] || 30_000))
      else
        send_json(res, 404, { error: 'Not found.' })
      end
    rescue StandardError => e
      blocked_err = e.message.to_s[0, 140]
      send_json(res, 400, { error: e.message })
    ensure
      skip_log = (req.path == '/health' && req.request_method == 'GET') || ['/', '/ui'].include?(req.path) || req.path.start_with?('/ui/api/')
      unless skip_log
        elapsed_ms = [(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000, 0].max.to_i
        log_detail = cmd_summary.empty? ? detail : "#{detail} #{cmd_summary}"
        mode_label = current_mode_label(config)
        eff_user = effective_user(config)
        meta_str = "mode=#{sanitize_log_token(mode_label.gsub(/\s+/, ''), 40)} root=#{sanitize_log_token(config[:home], 80)} user=#{sanitize_log_token(eff_user, 32)}"
        append_audit_log(res.status, elapsed_ms, req.request_method, req.path, log_detail, ip, meta_str)
        record_activity(runtime, {
          time: Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ'),
          status: res.status,
          durationMs: elapsed_ms,
          method: req.request_method,
          path: req.path,
          action: detail == '-' ? "#{req.request_method} #{req.path}" : detail,
          command: cmd_summary.empty? ? req.path : cmd_summary,
          blocked: !blocked_err.empty?,
          error: blocked_err,
          ip: ip,
          mode: mode_label,
          readOnly: config[:read_only] == true,
          noRoot: config[:no_root] == true,
          hostRoot: config[:home],
          effectiveUser: eff_user
        })
      end
    end
  end
  actual_port = server.config[:Port]
  runtime[:port] = actual_port
  expires_iso = Time.at(runtime[:session_expires_at]).utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ')
  shutdown = lambda do |reason|
    stop_keepalive_worker(runtime)
    append_audit_log(410, 0, 'SYS', '/', reason, '127.0.0.1') if reason && !reason.empty?
    st = read_state
    kill_pid(st['tunnelPid']) if st && st['tunnelPid'] && st['serverPid'] == Process.pid
    server.shutdown
  end
  runtime[:on_shutdown] = shutdown
  Thread.new do
    sleep max_lifetime_sec
    shutdown.call('max-session-lifetime-expired')
    exit!(0)
  end
  $stdout.puts JSON.generate(ready: true, port: actual_port, pid: Process.pid, keyHash: sha256_hex(api_key), expiresAt: expires_iso)
  $stdout.flush
  trap('HUP', 'IGNORE')
  trap('TERM') { shutdown.call('') }
  trap('INT') { shutdown.call('') }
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
  ui_password = generate_ui_password
  expected_key_hash = sha256_hex(api_key)
  mode = current_mode_label(flags)
  args = [RbConfig.ruby, File.expand_path(__FILE__), 'serve', '--port', flags[:port].to_s, '--home', flags[:home], '--max-lifetime', flags[:max_lifetime_min].to_s]
  args << (flags[:read_only] ? '--read-only' : '--allow-write')
  args << '--no-shell' if flags[:no_shell]
  args << (flags[:no_sudo] ? '--no-sudo' : '--allow-sudo')
  args << (flags[:no_root] ? '--no-root' : '--allow-root')

  File.open(SERVER_LOG_FILE, 'w') { |f| f.chmod(0o600) }
  server_pid = spawn({ 'FIK_API_KEY' => api_key, 'FIK_UI_PASSWORD' => ui_password }, *args, in: '/dev/null', out: [SERVER_LOG_FILE, 'w'], err: [LOG_FILE, 'a'], pgroup: true)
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
    'uiUrl' => "#{tunnel_url}/",
    'uiPassword' => ui_password,
    'uiPasswordChanged' => false,
    'mcpUrl' => "#{tunnel_url}/mcp",
    'apiUrl' => "#{tunnel_url}/api/v1",
    'apiKey' => api_key,
    'permissions' => {
      'readOnly' => flags[:read_only] == true,
      'noShell' => flags[:no_shell] == true,
      'noSudo' => flags[:no_sudo] == true,
      'noRoot' => flags[:no_root] == true
    },
    'startedAt' => Time.now.utc.iso8601,
    'expiresAt' => info['expiresAt'] || Time.at(Time.now.to_f + parse_max_lifetime_sec(flags)).utc.strftime('%Y-%m-%dT%H:%M:%S.%3NZ'),
    'maxLifetimeSec' => parse_max_lifetime_sec(flags).to_i
  }
  persisted = state.dup
  persisted.delete('uiPassword')
  write_state(persisted)
  expires_at_ts = Time.parse(state['expiresAt']).to_f
  if flags[:bg_child]
    write_bg_status(status: 'running', pid: Process.pid, method: bg_method, uiPassword: ui_password)
    run_keepalive_loop(info['port'], true, expires_at_ts)
    return
  end
  print_banner(state)
  $stdout.flush
  if flags[:keepalive]
    puts '[fik] Keepalive active (silent ping every 60s, stops at max session lifetime). Press Ctrl+C to return to shell.'
    $stdout.flush
    run_keepalive_loop(info['port'], false, expires_at_ts)
  end
end

def run_keepalive_loop(port, silent = false, expires_at_ts = 0.0)
  stopped = false
  trap('HUP', 'IGNORE') if silent
  trap('INT') { stopped = true }
  trap('TERM') { stopped = true }
  until stopped
    return if expires_at_ts.positive? && Time.now.to_f >= expires_at_ts

    60.times do
      return if stopped || (expires_at_ts.positive? && Time.now.to_f >= expires_at_ts)

      sleep 1
    end
    return if expires_at_ts.positive? && Time.now.to_f >= expires_at_ts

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
      curl -4 -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp" || curl -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp"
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
      --no-sudo               Block sudo, su, doas, pkexec, and visudo (default: on).
      --allow-sudo            Explicitly disable --no-sudo at startup.
      --no-root               Drop OS privileges to nobody when running as root and
                              block system paths/commands (default: on).
      --allow-root            Explicitly disable --no-root at startup.
      --read-only             Inspect-only mode (default when running as root).
      --allow-write           Explicitly disable default --read-only when running as root.
      --max-lifetime <mins>   Maximum session lifetime in minutes (1-1440, default 240).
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
    puts "      Web UI:  #{state['uiUrl'] || "#{state['tunnelUrl']}/"}"
    puts "      MCP URL: #{state['mcpUrl']}"
    puts "      API URL: #{state['apiUrl']}"
    puts "      Tunnel:  #{t_status}"
    if state['backgroundMode']
      sess = state['sessionName'] ? ": #{state['sessionName']}" : ''
      puts "      Session: background (#{state['backgroundMode']}#{sess})"
    end
    puts "      Started: #{state['startedAt']}"
    puts "      Expires: #{state['expiresAt']}" if state['expiresAt']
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
