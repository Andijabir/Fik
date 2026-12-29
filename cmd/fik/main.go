// fik v1.0.0 - Zero-dependency standalone Go CLI exposing any web host as an
// authenticated MCP server and REST API over a temporary Cloudflare Quick Tunnel.
// Build: go build -o fik ./cmd/fik
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	version        = "1.1.0"
	repoURL        = "https://github.com/Andijabir/Fik"
	bgSessionName  = "fik-session"
	maxBodyBytes   = 1024 * 1024
	maxReadBytes   = 512 * 1024
	maxShellOutput = 128 * 1024
	maxSearchFiles = 2000
)

var (
	uapiIdentRe       = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	uapiKeyRe         = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	tunnelURLRe       = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)
	procLineRe        = regexp.MustCompile(`^(\d+)\s+(\S+)\s+(\S+)\s+(.*)$`)
	skipSearchDirs    = map[string]bool{"node_modules": true, ".git": true, ".hg": true, ".svn": true}
	fikDirPath        string
	binDirPath        string
	stateFilePath     string
	logFilePath       string
	serverLogFilePath string
	tunnelLogFilePath string
	bgLogFilePath     string
	auditLogFilePath  string
	bgStatusFilePath  string
)

type config struct {
	APIKey   string
	ReadOnly bool
	NoShell  bool
	Home     string
}

type flags struct {
	ReadOnly   bool
	NoShell    bool
	NoTunnel   bool
	Keepalive  bool
	Background bool
	BgChild    bool
	ShowKey    bool
	Port       int
	Home       string
	Key        string
	LogTarget  string
	LogLines   int
}

type stateFile struct {
	Version        string `json:"version"`
	Runtime        string `json:"runtime"`
	ServerPID      int    `json:"serverPid"`
	TunnelPID      int    `json:"tunnelPid"`
	WorkerPID      int    `json:"workerPid,omitempty"`
	BackgroundMode string `json:"backgroundMode,omitempty"`
	SessionName    string `json:"sessionName,omitempty"`
	PublicHealth   string `json:"publicHealth,omitempty"`
	Port           int    `json:"port"`
	Home           string `json:"home"`
	Mode           string `json:"mode"`
	TunnelURL      string `json:"tunnelUrl"`
	MCPURL         string `json:"mcpUrl"`
	APIURL         string `json:"apiUrl"`
	APIKey         string `json:"apiKey"`
	StartedAt      string `json:"startedAt"`
}

func initPaths() {
	home, _ := os.UserHomeDir()
	fikDirPath = filepath.Join(home, ".fik")
	binDirPath = filepath.Join(fikDirPath, "bin")
	stateFilePath = filepath.Join(fikDirPath, "state.json")
	logFilePath = filepath.Join(fikDirPath, "fik.log")
	serverLogFilePath = filepath.Join(fikDirPath, "server.log")
	tunnelLogFilePath = filepath.Join(fikDirPath, "tunnel.log")
	bgLogFilePath = filepath.Join(fikDirPath, "bg.log")
	auditLogFilePath = filepath.Join(fikDirPath, "audit.log")
	bgStatusFilePath = filepath.Join(fikDirPath, "bg-status.json")
}

func ensureDirs() error {
	if err := os.MkdirAll(fikDirPath, 0o700); err != nil {
		return err
	}
	return os.MkdirAll(binDirPath, 0o700)
}

func readState() *stateFile {
	data, err := os.ReadFile(stateFilePath)
	if err != nil {
		return nil
	}
	var st stateFile
	if json.Unmarshal(data, &st) != nil {
		return nil
	}
	return &st
}

func writeState(st stateFile) error {
	if err := ensureDirs(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(stateFilePath, data, 0o600)
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func killPID(pid int) {
	if !processAlive(pid) {
		return
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = p.Signal(syscall.SIGTERM)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && processAlive(pid) {
		time.Sleep(50 * time.Millisecond)
	}
	if processAlive(pid) {
		_ = p.Kill()
	}
}

func stopBackgroundSession(st *stateFile) {
	if st == nil || st.BackgroundMode == "" {
		return
	}
	sess := st.SessionName
	if sess == "" {
		sess = bgSessionName
	}
	switch st.BackgroundMode {
	case "tmux":
		_ = exec.Command("tmux", "kill-session", "-t", sess).Start()
	case "screen":
		_ = exec.Command("screen", "-S", sess, "-X", "quit").Start()
	}
}

func stopExistingSession() bool {
	st := readState()
	if st == nil {
		return false
	}
	had := processAlive(st.TunnelPID) || processAlive(st.ServerPID) || processAlive(st.WorkerPID)
	killPID(st.WorkerPID)
	killPID(st.TunnelPID)
	killPID(st.ServerPID)
	stopBackgroundSession(st)
	_ = os.Remove(stateFilePath)
	_ = os.Remove(bgStatusFilePath)
	return had
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomAPIKey() string {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return "fik_" + hex.EncodeToString(buf)
}

func verifyBearer(r *http.Request, expected string) bool {
	auth := r.Header.Get("Authorization")
	alt := r.Header.Get("X-Api-Key")
	candidate := ""
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		candidate = strings.TrimSpace(auth[7:])
	} else {
		candidate = strings.TrimSpace(alt)
	}
	if candidate == "" {
		return false
	}
	a := sha256.Sum256([]byte(candidate))
	b := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func resolveConfinedPath(rootDir, rel string) (string, string, error) {
	realRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", "", err
	}
	if rel == "" {
		rel = "."
	}
	candidate := filepath.Join(realRoot, rel)
	if !filepath.IsAbs(candidate) {
		candidate, _ = filepath.Abs(candidate)
	}
	candidate = filepath.Clean(candidate)
	if candidate != realRoot && !strings.HasPrefix(candidate, realRoot+string(filepath.Separator)) {
		return "", "", errors.New("path escapes the configured host root directory")
	}

	probe := candidate
	for {
		if _, err := os.Lstat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	if _, statErr := os.Lstat(probe); statErr == nil {
		realProbe, err := filepath.EvalSymlinks(probe)
		if err != nil {
			return "", "", errors.New("symlink target cannot be verified inside the configured host root directory")
		}
		if realProbe != realRoot && !strings.HasPrefix(realProbe, realRoot+string(filepath.Separator)) {
			return "", "", errors.New("symlink escapes the configured host root directory")
		}
	}
	return realRoot, candidate, nil
}

func toolDefinitions(cfg config) []map[string]any {
	tools := []map[string]any{
		{"name": "host_info", "description": "Return OS, hostname, runtime version, root directory, disk usage, and active permission mode.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
		{"name": "log_tail", "description": "Read the last N lines (default 50, max 500) of a confined file or shortcut (fik, tunnel, server).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "lines": map[string]any{"type": "number"}}, "additionalProperties": false}},
		{"name": "proc_list", "description": "List running processes owned by the current host user (ps -u).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
		{"name": "cron_list", "description": "List crontab entries for the current host user (crontab -l).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
		{"name": "fs_list", "description": "List files and directories inside the confined host root.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "additionalProperties": false}},
		{"name": "fs_search", "description": "Search filenames and optional text content inside the confined host root.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "content": map[string]any{"type": "boolean"}, "maxResults": map[string]any{"type": "number"}}, "required": []string{"query"}, "additionalProperties": false}},
		{"name": "fs_read", "description": "Read a UTF-8 file inside the confined host root (capped at 512 KB).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}, "additionalProperties": false}},
	}
	if !cfg.ReadOnly {
		tools = append(tools,
			map[string]any{"name": "fs_write", "description": "Create or overwrite a UTF-8 file inside the confined host root.",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}}, "required": []string{"path", "content"}, "additionalProperties": false}},
			map[string]any{"name": "fs_patch", "description": "Apply an exact find-and-replace edit in a confined UTF-8 file.",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "search": map[string]any{"type": "string"}, "replace": map[string]any{"type": "string"}, "replaceAll": map[string]any{"type": "boolean"}}, "required": []string{"path", "search", "replace"}, "additionalProperties": false}},
			map[string]any{"name": "fs_delete", "description": "Delete a file or directory inside the confined host root.",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "recursive": map[string]any{"type": "boolean"}}, "required": []string{"path"}, "additionalProperties": false}},
			map[string]any{"name": "cpanel_uapi", "description": "Invoke cPanel UAPI directly (domains, SSL, databases, email, cron).",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"module": map[string]any{"type": "string"}, "func": map[string]any{"type": "string"}, "args": map[string]any{"type": "object"}}, "required": []string{"module", "func"}, "additionalProperties": false}},
		)
	}
	if !cfg.ReadOnly && !cfg.NoShell {
		tools = append(tools, map[string]any{"name": "shell_exec", "description": "Execute a shell command in the confined host root with timeout and output limits.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}, "cwd": map[string]any{"type": "string"}, "timeoutMs": map[string]any{"type": "number"}}, "required": []string{"command"}, "additionalProperties": false}})
	}
	return tools
}

func runHostInfo(cfg config) map[string]any {
	hostname, _ := os.Hostname()
	disk := "unavailable"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "df", "-h", cfg.Home).Output(); err == nil {
		disk = strings.TrimSpace(string(out))
	}
	mode := "full"
	if cfg.ReadOnly {
		mode = "read-only"
	} else if cfg.NoShell {
		mode = "no-shell"
	}
	return map[string]any{
		"hostname": hostname,
		"platform": runtime.GOOS,
		"arch":     runtime.GOARCH,
		"runtime":  "go " + runtime.Version(),
		"home":     cfg.Home,
		"mode":     mode,
		"disk":     disk,
	}
}

func runFsList(cfg config, rel string) (map[string]any, error) {
	realRoot, target, err := resolveConfinedPath(cfg.Home, rel)
	if err != nil {
		return nil, err
	}
	items, err := os.ReadDir(target)
	if err != nil {
		return nil, err
	}
	entries := make([]map[string]any, 0, len(items))
	for _, it := range items {
		etype := "file"
		if it.IsDir() {
			etype = "dir"
		} else if it.Type()&os.ModeSymlink != 0 {
			etype = "symlink"
		}
		var size int64
		var mtime any
		if info, err := os.Lstat(filepath.Join(target, it.Name())); err == nil {
			size = info.Size()
			mtime = info.ModTime().UTC().Format(time.RFC3339)
		}
		entries = append(entries, map[string]any{"name": it.Name(), "type": etype, "size": size, "mtime": mtime})
	}
	outRel, _ := filepath.Rel(realRoot, target)
	if outRel == "" {
		outRel = "."
	}
	return map[string]any{"path": outRel, "entries": entries}, nil
}

func runFsRead(cfg config, rel string) (map[string]any, error) {
	if strings.TrimSpace(rel) == "" {
		return nil, errors.New(`missing required "path" string`)
	}
	realRoot, target, err := resolveConfinedPath(cfg.Home, rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("target path is not a regular file")
	}
	if info.Size() > maxReadBytes {
		return nil, fmt.Errorf("file exceeds %d byte read limit", maxReadBytes)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, err
	}
	outRel, _ := filepath.Rel(realRoot, target)
	return map[string]any{"path": outRel, "size": info.Size(), "content": string(data)}, nil
}

func runFsWrite(cfg config, rel, content string) (map[string]any, error) {
	if cfg.ReadOnly {
		return nil, errors.New("server is running in --read-only mode")
	}
	if strings.TrimSpace(rel) == "" {
		return nil, errors.New(`missing required "path" string`)
	}
	if len(content) > maxBodyBytes {
		return nil, errors.New("content exceeds 1 MB write limit")
	}
	realRoot, target, err := resolveConfinedPath(cfg.Home, rel)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		return nil, err
	}
	outRel, _ := filepath.Rel(realRoot, target)
	return map[string]any{"ok": true, "path": outRel, "bytesWritten": len(content)}, nil
}

func runFsSearch(cfg config, query, rel string, searchContent bool, maxResults int) (map[string]any, error) {
	if strings.TrimSpace(query) == "" {
		return nil, errors.New(`missing required "query" string`)
	}
	needle := strings.ToLower(query)
	if maxResults <= 0 {
		maxResults = 50
	}
	if maxResults > 200 {
		maxResults = 200
	}
	realRoot, target, err := resolveConfinedPath(cfg.Home, rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		return nil, errors.New("search target path is not a directory")
	}

	matches := []map[string]any{}
	scanned := 0
	truncated := false
	stack := []string{target}
	for len(stack) > 0 && len(matches) < maxResults && scanned < maxSearchFiles {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		items, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, it := range items {
			if len(matches) >= maxResults || scanned >= maxSearchFiles {
				truncated = true
				break
			}
			if it.Type()&os.ModeSymlink != 0 {
				continue
			}
			full := filepath.Join(dir, it.Name())
			if it.IsDir() {
				if !skipSearchDirs[it.Name()] {
					stack = append(stack, full)
				}
				continue
			}
			if !it.Type().IsRegular() {
				continue
			}
			scanned++
			nameHit := strings.Contains(strings.ToLower(it.Name()), needle)
			hitLine := 0
			hitSnippet := ""
			if searchContent {
				if fi, err := os.Stat(full); err == nil && fi.Size() <= maxReadBytes {
					if data, err := os.ReadFile(full); err == nil {
						prefix := data
						if len(prefix) > 1024 {
							prefix = prefix[:1024]
						}
						if !bytes.ContainsRune(prefix, 0) {
							for i, line := range strings.Split(string(data), "\n") {
								if strings.Contains(strings.ToLower(line), needle) {
									hitLine = i + 1
									hitSnippet = strings.TrimRight(line, "\r")
									if len(hitSnippet) > 200 {
										hitSnippet = hitSnippet[:200]
									}
									break
								}
							}
						}
					}
				}
			}
			if nameHit || hitLine > 0 {
				outRel, _ := filepath.Rel(realRoot, full)
				matchType := "name"
				if nameHit && hitLine > 0 {
					matchType = "both"
				} else if hitLine > 0 {
					matchType = "content"
				}
				entry := map[string]any{"path": outRel, "matchType": matchType}
				if hitLine > 0 {
					entry["line"] = hitLine
					entry["snippet"] = hitSnippet
				}
				matches = append(matches, entry)
			}
		}
	}
	if len(stack) > 0 && scanned >= maxSearchFiles {
		truncated = true
	}
	outRel, _ := filepath.Rel(realRoot, target)
	if outRel == "" {
		outRel = "."
	}
	return map[string]any{
		"query":         query,
		"path":          outRel,
		"contentSearch": searchContent,
		"matches":       matches,
		"scanned":       scanned,
		"truncated":     truncated,
	}, nil
}

func runFsPatch(cfg config, rel, search, replace string, replaceAll bool) (map[string]any, error) {
	if cfg.ReadOnly {
		return nil, errors.New("server is running in --read-only mode")
	}
	if strings.TrimSpace(rel) == "" {
		return nil, errors.New(`missing required "path" string`)
	}
	if search == "" {
		return nil, errors.New(`missing required non-empty "search" string`)
	}
	realRoot, target, err := resolveConfinedPath(cfg.Home, rel)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("target path is not a regular file")
	}
	if info.Size() > maxBodyBytes {
		return nil, errors.New("file exceeds 1 MB patch limit")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, err
	}
	original := string(data)
	count := strings.Count(original, search)
	if count == 0 {
		return nil, errors.New("search text was not found in target file")
	}
	if count > 1 && !replaceAll {
		return nil, fmt.Errorf("search text matched %d times; provide more context or pass replaceAll: true", count)
	}
	updated := ""
	replacements := 1
	if replaceAll {
		updated = strings.ReplaceAll(original, search, replace)
		replacements = count
	} else {
		updated = strings.Replace(original, search, replace, 1)
	}
	if len(updated) > maxBodyBytes {
		return nil, errors.New("patched file exceeds 1 MB size limit")
	}
	if err := os.WriteFile(target, []byte(updated), info.Mode().Perm()); err != nil {
		return nil, err
	}
	outRel, _ := filepath.Rel(realRoot, target)
	return map[string]any{"ok": true, "path": outRel, "replacements": replacements}, nil
}

func runLogTail(cfg config, source string, lines int) (map[string]any, error) {
	if lines <= 0 {
		lines = 50
	}
	if lines > 500 {
		lines = 500
	}
	shortcuts := map[string]string{
		"fik":    logFilePath,
		"tunnel": tunnelLogFilePath,
		"server": serverLogFilePath,
	}
	key := strings.TrimSpace(source)
	if key == "" {
		key = "tunnel"
	}
	target := ""
	label := key
	if p, ok := shortcuts[key]; ok {
		target = p
		if _, err := os.Stat(target); err != nil {
			return map[string]any{"source": label, "lines": lines, "exists": false, "content": ""}, nil
		}
	} else {
		realRoot, t, err := resolveConfinedPath(cfg.Home, key)
		if err != nil {
			return nil, err
		}
		target = t
		label, _ = filepath.Rel(realRoot, target)
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("target path is not a regular file")
		}
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := info.Size() - 256*1024
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	all := strings.Split(string(raw), "\n")
	if len(all) > 0 && all[len(all)-1] == "" {
		all = all[:len(all)-1]
	}
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return map[string]any{"source": label, "lines": lines, "exists": true, "content": strings.Join(all, "\n")}, nil
}

func runProcList() map[string]any {
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	args := []string{"-o", "pid=,pcpu=,pmem=,args="}
	if username != "" {
		args = []string{"-u", username, "-o", "pid=,pcpu=,pmem=,args="}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "ps", args...).Output()
	processes := []map[string]any{}
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if len(processes) >= 200 {
			break
		}
		if m := procLineRe.FindStringSubmatch(line); m != nil {
			pid, _ := strconv.Atoi(m[1])
			cmd := m[4]
			if len(cmd) > 300 {
				cmd = cmd[:300]
			}
			processes = append(processes, map[string]any{"pid": pid, "cpu": m[2], "mem": m[3], "command": cmd})
		} else {
			if len(line) > 300 {
				line = line[:300]
			}
			processes = append(processes, map[string]any{"pid": nil, "cpu": "", "mem": "", "command": line})
		}
	}
	if username == "" {
		username = "current"
	}
	return map[string]any{"user": username, "count": len(processes), "processes": processes}
}

func runCronList() (map[string]any, error) {
	if _, err := exec.LookPath("crontab"); err != nil {
		return map[string]any{"entries": []string{}, "note": "crontab command is not available on this host."}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "crontab", "-l")
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if strings.Contains(strings.ToLower(stderr.String()), "no crontab") {
			return map[string]any{"entries": []string{}, "note": "No crontab configured for this user."}, nil
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	entries := []string{}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.TrimSpace(line) != "" {
			entries = append(entries, strings.TrimRight(line, "\r"))
		}
	}
	return map[string]any{"entries": entries, "note": nil}, nil
}

func runFsDelete(cfg config, rel string, recursive bool) (map[string]any, error) {
	if cfg.ReadOnly {
		return nil, errors.New("server is running in --read-only mode")
	}
	if strings.TrimSpace(rel) == "" {
		return nil, errors.New(`missing required "path" string`)
	}
	realRoot, target, err := resolveConfinedPath(cfg.Home, rel)
	if err != nil {
		return nil, err
	}
	if target == realRoot {
		return nil, errors.New("refusing to delete the configured host root directory")
	}
	if recursive {
		err = os.RemoveAll(target)
	} else {
		err = os.Remove(target)
	}
	if err != nil {
		return nil, err
	}
	outRel, _ := filepath.Rel(realRoot, target)
	return map[string]any{"ok": true, "deleted": outRel}, nil
}

func runCpanelUapi(cfg config, mod, fn string, args map[string]any) (map[string]any, error) {
	if cfg.ReadOnly {
		return nil, errors.New("server is running in --read-only mode")
	}
	if !uapiIdentRe.MatchString(mod) {
		return nil, errors.New("invalid cPanel UAPI module name")
	}
	if !uapiIdentRe.MatchString(fn) {
		return nil, errors.New("invalid cPanel UAPI function name")
	}
	uapiBin := "uapi"
	if _, err := os.Stat("/usr/bin/uapi"); err == nil {
		uapiBin = "/usr/bin/uapi"
	}
	argv := []string{"--output=json", mod, fn}
	for k, v := range args {
		if !uapiKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid UAPI parameter key: %s", k)
		}
		argv = append(argv, fmt.Sprintf("%s=%v", k, v))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, uapiBin, argv...)
	cmd.Dir = cfg.Home
	out, err := cmd.Output()
	var parsed any
	if json.Unmarshal(out, &parsed) != nil {
		parsed = string(out)
	}
	return map[string]any{"ok": err == nil, "result": parsed}, nil
}

func runShellExec(cfg config, command, relCwd string, timeoutMs float64) (map[string]any, error) {
	if cfg.ReadOnly || cfg.NoShell {
		return nil, errors.New("shell_exec is disabled in the current mode")
	}
	if strings.TrimSpace(command) == "" {
		return nil, errors.New(`missing required "command" string`)
	}
	if len(command) > 4000 {
		return nil, errors.New("command exceeds 4000 character limit")
	}
	_, cwd, err := resolveConfinedPath(cfg.Home, relCwd)
	if err != nil {
		return nil, err
	}
	if timeoutMs <= 0 {
		timeoutMs = 30000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	}
	if timeoutMs > 60000 {
		timeoutMs = 60000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "HOME="+cfg.Home)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	outStr := stdout.String()
	errStr := stderr.String()
	truncated := len(outStr) > maxShellOutput || len(errStr) > maxShellOutput
	if len(outStr) > maxShellOutput {
		outStr = outStr[:maxShellOutput]
	}
	if len(errStr) > maxShellOutput {
		errStr = errStr[:maxShellOutput]
	}
	return map[string]any{
		"ok":        err == nil && !timedOut,
		"exitCode":  exitCode,
		"timedOut":  timedOut,
		"truncated": truncated,
		"stdout":    outStr,
		"stderr":    errStr,
	}, nil
}

func executeTool(cfg config, name string, args map[string]any) (any, error) {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	switch name {
	case "host_info":
		return runHostInfo(cfg), nil
	case "log_tail":
		lines, _ := args["lines"].(float64)
		return runLogTail(cfg, str("path"), int(lines))
	case "proc_list":
		return runProcList(), nil
	case "cron_list":
		return runCronList()
	case "fs_list":
		return runFsList(cfg, str("path"))
	case "fs_search":
		contentFlag, _ := args["content"].(bool)
		maxRes, _ := args["maxResults"].(float64)
		return runFsSearch(cfg, str("query"), str("path"), contentFlag, int(maxRes))
	case "fs_read":
		return runFsRead(cfg, str("path"))
	case "fs_write":
		return runFsWrite(cfg, str("path"), str("content"))
	case "fs_patch":
		all, _ := args["replaceAll"].(bool)
		return runFsPatch(cfg, str("path"), str("search"), str("replace"), all)
	case "fs_delete":
		rec, _ := args["recursive"].(bool)
		return runFsDelete(cfg, str("path"), rec)
	case "cpanel_uapi":
		sub, _ := args["args"].(map[string]any)
		return runCpanelUapi(cfg, str("module"), str("func"), sub)
	case "shell_exec":
		tm, _ := args["timeoutMs"].(float64)
		return runShellExec(cfg, str("command"), str("cwd"), tm)
	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

var supportedMCPVersions = []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"}

func isSupportedMCPVersion(v string) bool {
	for _, s := range supportedMCPVersions {
		if s == v {
			return true
		}
	}
	return false
}

func handleMcpRPC(cfg config, payload map[string]any) map[string]any {
	if payload["jsonrpc"] != "2.0" {
		return map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "Invalid JSON-RPC 2.0 request."}}
	}
	id := payload["id"]
	method, _ := payload["method"].(string)
	params, _ := payload["params"].(map[string]any)
	switch method {
	case "server/discover":
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
			"resultType":        "complete",
			"supportedVersions": supportedMCPVersions,
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"_meta": map[string]any{
				"io.modelcontextprotocol/serverInfo": map[string]any{"name": "fik-host", "version": version},
			},
			"ttlMs":      3600000,
			"cacheScope": "private",
		}}
	case "initialize":
		reqVer, _ := params["protocolVersion"].(string)
		negotiated := "2025-03-26"
		if isSupportedMCPVersion(reqVer) {
			negotiated = reqVer
		}
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
			"protocolVersion": negotiated,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fik-host", "version": version},
		}}
	case "notifications/initialized":
		return nil
	case "ping":
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}}
	case "tools/list":
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"tools": toolDefinitions(cfg)}}
	case "tools/call":
		name, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]any)
		result, err := executeTool(cfg, name, args)
		if err != nil {
			return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
				"isError": true,
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
			}}
		}
		text, _ := json.MarshalIndent(result, "", "  ")
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(text)}},
		}}
	default:
		return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "Method not found: " + method}}
	}
}

func sendJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(data)
}

func readJSONBody(r *http.Request) (map[string]any, error) {
	limited := io.LimitReader(r.Body, maxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBodyBytes {
		return nil, errors.New("request body exceeds 1 MB limit")
	}
	if strings.TrimSpace(string(raw)) == "" {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("invalid JSON request body")
	}
	if out == nil {
		return nil, errors.New("JSON body must be an object")
	}
	return out, nil
}

func downloadBinary(url, dest string) error {
	var errs []string
	client := &http.Client{Timeout: 3 * time.Minute}
	if resp, err := client.Get(url); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out, err := os.Create(dest); err == nil {
				_, copyErr := io.Copy(out, resp.Body)
				closeErr := out.Close()
				if copyErr == nil && closeErr == nil {
					return nil
				}
				errs = append(errs, fmt.Sprintf("http: %v %v", copyErr, closeErr))
				_ = os.Remove(dest)
			}
		} else {
			errs = append(errs, fmt.Sprintf("http: %s", resp.Status))
		}
	} else {
		errs = append(errs, fmt.Sprintf("http: %v", err))
	}

	for _, args := range [][]string{
		{"curl", "-4", "-fL", "--show-error", "--connect-timeout", "15", "--retry", "2", url, "-o", dest},
		{"curl", "-fL", "--show-error", "--connect-timeout", "15", "--retry", "1", url, "-o", dest},
		{"wget", "-q", "--timeout=20", "--tries=2", "-O", dest, url},
	} {
		if _, err := exec.LookPath(args[0]); err != nil {
			continue
		}
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err == nil {
			return nil
		} else {
			errs = append(errs, fmt.Sprintf("%s: %s", args[0], strings.TrimSpace(string(out))))
			_ = os.Remove(dest)
		}
	}
	return fmt.Errorf("failed to download cloudflared:\n  - %s\nPlace it manually at %s or run \"start fik --no-tunnel\"",
		strings.Join(errs, "\n  - "), filepath.Join(binDirPath, "cloudflared"))
}

func extractTgz(tgzPath, destDir string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	const maxExtractBytes = 200 * 1024 * 1024
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return errors.New("cloudflared binary not found in downloaded archive")
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) != "cloudflared" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		tmpTarget := filepath.Join(destDir, "cloudflared.tmp")
		target := filepath.Join(destDir, "cloudflared")
		out, err := os.OpenFile(tmpTarget, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, maxExtractBytes+1))
		closeErr := out.Close()
		if copyErr != nil {
			_ = os.Remove(tmpTarget)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmpTarget)
			return closeErr
		}
		if n > maxExtractBytes {
			_ = os.Remove(tmpTarget)
			return errors.New("cloudflared archive entry exceeds size limit")
		}
		if n < 1024*1024 {
			_ = os.Remove(tmpTarget)
			return fmt.Errorf("extracted cloudflared binary is unexpectedly small (%d bytes)", n)
		}
		if err := os.Chmod(tmpTarget, 0o755); err != nil {
			_ = os.Remove(tmpTarget)
			return err
		}
		return os.Rename(tmpTarget, target)
	}
}

func resolveCloudflared() (string, error) {
	if p, err := exec.LookPath("cloudflared"); err == nil {
		return p, nil
	}
	home, _ := os.UserHomeDir()
	for _, c := range []string{
		filepath.Join(binDirPath, "cloudflared"),
		filepath.Join(home, ".local", "bin", "cloudflared"),
		"/usr/local/bin/cloudflared",
	} {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}

	var asset string
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "linux/amd64":
		asset = "cloudflared-linux-amd64"
	case "linux/arm64":
		asset = "cloudflared-linux-arm64"
	case "darwin/arm64":
		asset = "cloudflared-darwin-arm64.tgz"
	case "darwin/amd64":
		asset = "cloudflared-darwin-amd64.tgz"
	default:
		return "", fmt.Errorf("unsupported platform (%s/%s); install cloudflared manually", runtime.GOOS, runtime.GOARCH)
	}
	if err := ensureDirs(); err != nil {
		return "", err
	}
	localBin := filepath.Join(binDirPath, "cloudflared")
	url := "https://github.com/cloudflare/cloudflared/releases/latest/download/" + asset
	fmt.Println("[fik] cloudflared not found. Downloading binary (~40 MB) to ~/.fik/bin/...")
	if strings.HasSuffix(asset, ".tgz") {
		tgz := filepath.Join(binDirPath, asset+".tmp")
		if err := downloadBinary(url, tgz); err != nil {
			return "", err
		}
		defer os.Remove(tgz)
		if err := extractTgz(tgz, binDirPath); err != nil {
			return "", err
		}
	} else {
		tmp := localBin + ".tmp"
		if err := downloadBinary(url, tmp); err != nil {
			return "", err
		}
		info, err := os.Stat(tmp)
		if err != nil || info.Size() < 1024*1024 {
			_ = os.Remove(tmp)
			return "", errors.New("downloaded cloudflared file is unexpectedly small")
		}
		_ = os.Chmod(tmp, 0o755)
		if err := os.Rename(tmp, localBin); err != nil {
			return "", err
		}
	}
	_ = os.Chmod(localBin, 0o755)
	return localBin, nil
}

func readLogTail(p string, lines int) string {
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		return ""
	}
	parts := strings.Split(content, "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	return strings.Join(parts, "\n")
}

func startTunnel(cfBin string, port int) (string, int, error) {
	// Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
	// hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
	logFile, err := os.OpenFile(tunnelLogFilePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	cmd := exec.Command(cfBin, "tunnel", "--no-autoupdate", "--url", fmt.Sprintf("http://127.0.0.1:%d", port))
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return "", 0, err
	}
	_ = logFile.Close()

	deadline := time.Now().Add(40 * time.Second)
	tunnelURL := ""
	var urlSeenAt time.Time
	registeredRe := regexp.MustCompile(`(?i)Registered tunnel connection`)

	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(tunnelLogFilePath)
		text := string(data)
		if tunnelURL == "" {
			if m := tunnelURLRe.FindString(text); m != "" {
				tunnelURL = m
				urlSeenAt = time.Now()
			}
		}
		if tunnelURL != "" && registeredRe.MatchString(text) {
			if !processAlive(cmd.Process.Pid) {
				tail := readLogTail(tunnelLogFilePath, 8)
				return "", 0, fmt.Errorf("cloudflared exited right after connecting\n%s", tail)
			}
			return tunnelURL, cmd.Process.Pid, nil
		}
		if !processAlive(cmd.Process.Pid) {
			tail := readLogTail(tunnelLogFilePath, 8)
			return "", 0, fmt.Errorf("cloudflared exited early; check ~/.fik/tunnel.log\n%s", tail)
		}
		if tunnelURL != "" && time.Since(urlSeenAt) >= 15*time.Second {
			return tunnelURL, cmd.Process.Pid, nil
		}
		time.Sleep(150 * time.Millisecond)
	}

	killPID(cmd.Process.Pid)
	tail := readLogTail(tunnelLogFilePath, 8)
	return "", 0, fmt.Errorf("timed out waiting for Cloudflare tunnel URL; check ~/.fik/tunnel.log\n%s", tail)
}

type probeResult struct {
	OK     bool
	Status int
	Err    string
}

func probeURLStatus(url string, timeoutSec int, bearerToken string) probeResult {
	lastErr := ""
	if _, err := exec.LookPath("curl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec+2)*time.Second)
		defer cancel()
		args := []string{"-4", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "4", "--max-time", strconv.Itoa(timeoutSec)}
		if bearerToken != "" {
			args = append(args, "-K", "-")
		}
		args = append(args, url)
		cmd := exec.CommandContext(ctx, "curl", args...)
		if bearerToken != "" {
			safe := strings.NewReplacer("\r", "", "\n", "", "\"", "", "\\", "").Replace(bearerToken)
			cmd.Stdin = strings.NewReader("header = \"Authorization: Bearer " + safe + "\"\n")
		}
		out, err := cmd.Output()
		if code, convErr := strconv.Atoi(strings.TrimSpace(string(out))); convErr == nil && code > 0 {
			return probeResult{OK: code == 200, Status: code}
		}
		if err != nil {
			lastErr = err.Error()
		}
	}
	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return probeResult{OK: false, Status: 0, Err: err.Error()}
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		if lastErr == "" {
			lastErr = err.Error()
		}
		return probeResult{OK: false, Status: 0, Err: lastErr}
	}
	_ = resp.Body.Close()
	return probeResult{OK: resp.StatusCode == 200, Status: resp.StatusCode}
}

func probePublicHealth(tunnelURL string) probeResult {
	last := probeResult{OK: false, Err: "no attempt"}
	for i := 0; i < 6; i++ {
		last = probeURLStatus(tunnelURL+"/health", 5, "")
		if last.OK {
			return last
		}
		if i < 5 {
			time.Sleep(2 * time.Second)
		}
	}
	return last
}

func probePublicAuth(tunnelURL, apiKey string) probeResult {
	last := probeResult{OK: false, Err: "no attempt"}
	for i := 0; i < 3; i++ {
		last = probeURLStatus(tunnelURL+"/mcp", 5, apiKey)
		if last.OK || last.Status == 401 {
			return last
		}
		if i < 2 {
			time.Sleep(1500 * time.Millisecond)
		}
	}
	return last
}

type bgStatus struct {
	Status string `json:"status"`
	PID    int    `json:"pid,omitempty"`
	Method string `json:"method,omitempty"`
	Error  string `json:"error,omitempty"`
}

func writeBgStatus(s bgStatus) {
	_ = ensureDirs()
	if data, err := json.Marshal(s); err == nil {
		_ = os.WriteFile(bgStatusFilePath, data, 0o600)
	}
}

func readBgStatus() *bgStatus {
	data, err := os.ReadFile(bgStatusFilePath)
	if err != nil {
		return nil
	}
	var s bgStatus
	if json.Unmarshal(data, &s) != nil {
		return nil
	}
	return &s
}

func detectBackgroundMethod() string {
	if _, err := exec.LookPath("tmux"); err == nil {
		return "tmux"
	}
	if _, err := exec.LookPath("screen"); err == nil {
		return "screen"
	}
	return "nohup"
}

func launchBackground(f flags) error {
	if err := ensureDirs(); err != nil {
		return err
	}
	if stopExistingSession() {
		fmt.Println("[fik] Stopped previous session.")
	}
	method := detectBackgroundMethod()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	childArgs := []string{exe, "start", "--bg-child", "--port", strconv.Itoa(f.Port), "--home", f.Home}
	if f.ReadOnly {
		childArgs = append(childArgs, "--read-only")
	}
	if f.NoShell {
		childArgs = append(childArgs, "--no-shell")
	}
	if f.NoTunnel {
		childArgs = append(childArgs, "--no-tunnel")
	}
	_ = os.WriteFile(bgLogFilePath, []byte{}, 0o600)
	writeBgStatus(bgStatus{Status: "launching", Method: method})

	shellWrap := `log="$1"; shift; exec "$@" >"$log" 2>&1`
	switch method {
	case "tmux":
		_ = exec.Command("tmux", "kill-session", "-t", bgSessionName).Run()
		args := append([]string{"new-session", "-d", "-s", bgSessionName, "--", "sh", "-c", shellWrap, "_", bgLogFilePath}, childArgs...)
		cmd := exec.Command("tmux", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return err
		}
	case "screen":
		_ = exec.Command("screen", "-S", bgSessionName, "-X", "quit").Run()
		args := append([]string{"-dmS", bgSessionName, "sh", "-c", shellWrap, "_", bgLogFilePath}, childArgs...)
		cmd := exec.Command("screen", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return err
		}
	default:
		logF, err := os.OpenFile(bgLogFilePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		var cmd *exec.Cmd
		if _, err := exec.LookPath("nohup"); err == nil {
			cmd = exec.Command("nohup", childArgs...)
		} else {
			cmd = exec.Command(childArgs[0], childArgs[1:]...)
		}
		cmd.Stdout = logF
		cmd.Stderr = logF
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		err = cmd.Start()
		_ = logF.Close()
		if err != nil {
			return err
		}
	}

	fmt.Printf("[fik] Starting in background via %s...\n", method)
	deadline := time.Now().Add(240 * time.Second)
	lastCount := 0
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(bgLogFilePath); err == nil {
			lines := []string{}
			for _, ln := range strings.Split(string(data), "\n") {
				if strings.TrimSpace(ln) != "" {
					lines = append(lines, ln)
				}
			}
			for lastCount < len(lines) {
				line := lines[lastCount]
				lastCount++
				if strings.HasPrefix(line, "[fik] ") && !strings.HasPrefix(line, "[fik] Error:") {
					fmt.Println(line)
				}
			}
		}
		if st := readState(); st != nil && processAlive(st.ServerPID) {
			st.BackgroundMode = method
			if method != "nohup" {
				st.SessionName = bgSessionName
			}
			_ = writeState(*st)
			printBanner(*st)
			return nil
		}
		if bg := readBgStatus(); bg != nil {
			if bg.Status == "error" {
				return errors.New(bg.Error)
			}
			if bg.PID > 0 && !processAlive(bg.PID) && readState() == nil {
				return fmt.Errorf("background process exited early\n%s", readLogTail(bgLogFilePath, 8))
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for background session\n%s", readLogTail(bgLogFilePath, 8))
}

func printBanner(st stateFile) {
	border := strings.Repeat("-", 68)
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"fik-host": map[string]any{
				"type":    "http",
				"url":     st.MCPURL,
				"headers": map[string]string{"Authorization": "Bearer " + st.APIKey},
			},
		},
	}
	cfgJSON, _ := json.MarshalIndent(cfg, "", "  ")
	fmt.Println()
	fmt.Println(border)
	fmt.Println("fik is live. Paste this into your AI agent to install the MCP:")
	fmt.Println(border)
	fmt.Printf("MCP URL:  %s\n", st.MCPURL)
	fmt.Printf("API URL:  %s\n", st.APIURL)
	fmt.Printf("API Key:  %s\n", st.APIKey)
	fmt.Printf("Header:   Authorization: Bearer %s\n", st.APIKey)
	fmt.Printf("Mode:     %s  |  Root: %s\n", st.Mode, st.Home)
	if st.BackgroundMode != "" {
		sess := ""
		if st.SessionName != "" {
			sess = ": " + st.SessionName
		}
		fmt.Printf("Session:  background (%s%s) — safe to close terminal\n", st.BackgroundMode, sess)
	} else {
		fmt.Println("Session:  detached — keeps running on exit (or --background)")
	}
	fmt.Println()
	fmt.Println("Agent Config (JSON):")
	fmt.Println(string(cfgJSON))
	fmt.Println(border)
	fmt.Println("Link expired? Just run `start fik` again for a new key & tunnel.")
	fmt.Println("Stop: fik stop   |   Status: fik status   |   Help: fik help   |   Check: fik doctor")
	fmt.Println()
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func sanitizeLogToken(val string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(val) && b.Len() < maxLen; i++ {
		c := val[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func clientIP(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		return sanitizeLogToken(cf, 64)
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
		if first != "" {
			return sanitizeLogToken(first, 64)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return sanitizeLogToken(host, 64)
	}
	return sanitizeLogToken(r.RemoteAddr, 64)
}

func appendAuditLog(status int, durationMs int64, method, pathname, detail, ip string) {
	_ = ensureDirs()
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	line := fmt.Sprintf("%s %d %dms %s %s %s %s\n",
		ts,
		status,
		durationMs,
		sanitizeLogToken(method, 12),
		sanitizeLogToken(pathname, 120),
		sanitizeLogToken(detail, 80),
		sanitizeLogToken(ip, 64),
	)
	fh, err := os.OpenFile(auditLogFilePath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer fh.Close()
	_, _ = fh.WriteString(line)
}

func parseArgs(argv []string) (string, flags, error) {
	home, _ := os.UserHomeDir()
	cmd := "start"
	f := flags{Home: home, LogTarget: "audit", LogLines: 50}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "start", "stop", "status", "restart", "doctor", "logs", "update", "uninstall", "help", "serve", "version":
			cmd = tok
		case "audit", "server", "tunnel", "bg", "fik":
			if cmd == "logs" {
				f.LogTarget = tok
			} else if tok != "fik" {
				return "", f, fmt.Errorf("unknown argument: %s", tok)
			}
		case "--read-only":
			f.ReadOnly = true
		case "--no-shell":
			f.NoShell = true
		case "--no-tunnel":
			f.NoTunnel = true
		case "--keepalive":
			f.Keepalive = true
		case "--background", "--bg":
			f.Background = true
		case "--bg-child":
			f.BgChild = true
		case "--show-key":
			f.ShowKey = true
		case "-n", "--lines":
			if i+1 >= len(argv) {
				return "", f, errors.New("missing value for --lines")
			}
			i++
			n, err := strconv.Atoi(argv[i])
			if err != nil || n < 1 || n > 500 {
				return "", f, errors.New("invalid --lines value (use 1-500)")
			}
			f.LogLines = n
		case "--port":
			if i+1 >= len(argv) {
				return "", f, errors.New("missing value for --port")
			}
			i++
			p, err := strconv.Atoi(argv[i])
			if err != nil || p < 0 || p > 65535 {
				return "", f, errors.New("invalid --port value (use 0-65535)")
			}
			f.Port = p
		case "--home":
			if i+1 >= len(argv) {
				return "", f, errors.New("missing value for --home")
			}
			i++
			abs, _ := filepath.Abs(argv[i])
			f.Home = abs
		case "--key":
			if i+1 >= len(argv) {
				return "", f, errors.New("missing value for --key")
			}
			i++
			f.Key = argv[i]
		case "-h", "--help":
			cmd = "help"
		case "-v", "--version":
			cmd = "version"
		default:
			return "", f, fmt.Errorf("unknown argument: %s", tok)
		}
	}
	return cmd, f, nil
}

func runServe(f flags) error {
	signal.Ignore(syscall.SIGHUP)
	apiKey := os.Getenv("FIK_API_KEY")
	if apiKey == "" {
		apiKey = f.Key
	}
	if apiKey == "" {
		return errors.New("missing API key (expected FIK_API_KEY env or --key flag)")
	}
	cfg := config{APIKey: apiKey, ReadOnly: f.ReadOnly, NoShell: f.NoShell, Home: f.Home}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		started := time.Now()
		detail := "-"
		w := &statusRecorder{ResponseWriter: rw, status: 200}
		defer func() {
			if r.URL.Path == "/health" && r.Method == http.MethodGet {
				return
			}
			appendAuditLog(w.status, time.Since(started).Milliseconds(), r.Method, r.URL.Path, detail, clientIP(r))
		}()
		if r.URL.Path == "/health" && r.Method == http.MethodGet {
			sendJSON(w, 200, map[string]any{"ok": true, "service": "fik"})
			return
		}
		if !verifyBearer(r, cfg.APIKey) {
			sendJSON(w, 401, map[string]any{"error": "Unauthorized. Provide Authorization: Bearer <api_key>."})
			return
		}
		if r.URL.Path == "/mcp" {
			reqProto := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
			if isSupportedMCPVersion(reqProto) {
				w.Header().Set("MCP-Protocol-Version", reqProto)
			} else {
				w.Header().Set("MCP-Protocol-Version", supportedMCPVersions[0])
			}
		}
		var out any
		var err error
		switch {
		case r.URL.Path == "/mcp" && r.Method == http.MethodGet:
			names := []string{}
			for _, t := range toolDefinitions(cfg) {
				if n, ok := t["name"].(string); ok {
					names = append(names, n)
				}
			}
			sendJSON(w, 200, map[string]any{"name": "fik-host", "version": version, "transport": "streamable-http", "protocolVersions": supportedMCPVersions, "tools": names})
			return
		case r.URL.Path == "/mcp" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				sendJSON(w, 400, map[string]any{"error": bErr.Error()})
				return
			}
			if m, ok := body["method"].(string); ok {
				if m == "tools/call" {
					if params, ok := body["params"].(map[string]any); ok {
						if name, ok := params["name"].(string); ok && name != "" {
							detail = "tools/call:" + name
						} else {
							detail = m
						}
					} else {
						detail = m
					}
				} else {
					detail = m
				}
			}
			reply := handleMcpRPC(cfg, body)
			if reply == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			sendJSON(w, 200, reply)
			return
		case r.URL.Path == "/api/v1/host/info" && r.Method == http.MethodGet:
			out = runHostInfo(cfg)
		case r.URL.Path == "/api/v1/logs/tail" && r.Method == http.MethodGet:
			ln, _ := strconv.Atoi(r.URL.Query().Get("lines"))
			out, err = runLogTail(cfg, r.URL.Query().Get("path"), ln)
		case r.URL.Path == "/api/v1/proc/list" && r.Method == http.MethodGet:
			out = runProcList()
		case r.URL.Path == "/api/v1/cron/list" && r.Method == http.MethodGet:
			out, err = runCronList()
		case r.URL.Path == "/api/v1/fs/list" && r.Method == http.MethodGet:
			out, err = runFsList(cfg, r.URL.Query().Get("path"))
		case r.URL.Path == "/api/v1/fs/search" && r.Method == http.MethodGet:
			cv := strings.ToLower(r.URL.Query().Get("content"))
			mr, _ := strconv.Atoi(r.URL.Query().Get("maxResults"))
			out, err = runFsSearch(cfg, r.URL.Query().Get("query"), r.URL.Query().Get("path"), cv == "true" || cv == "1", mr)
		case r.URL.Path == "/api/v1/fs/read" && r.Method == http.MethodGet:
			out, err = runFsRead(cfg, r.URL.Query().Get("path"))
		case r.URL.Path == "/api/v1/fs/write" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				p, _ := body["path"].(string)
				c, _ := body["content"].(string)
				out, err = runFsWrite(cfg, p, c)
			}
		case r.URL.Path == "/api/v1/fs/patch" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				p, _ := body["path"].(string)
				s, _ := body["search"].(string)
				rep, _ := body["replace"].(string)
				all, _ := body["replaceAll"].(bool)
				out, err = runFsPatch(cfg, p, s, rep, all)
			}
		case r.URL.Path == "/api/v1/fs/delete" && r.Method == http.MethodDelete:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				p, _ := body["path"].(string)
				if p == "" {
					p = r.URL.Query().Get("path")
				}
				rec, _ := body["recursive"].(bool)
				out, err = runFsDelete(cfg, p, rec)
			}
		case r.URL.Path == "/api/v1/cpanel/uapi" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				m, _ := body["module"].(string)
				fn, _ := body["func"].(string)
				sub, _ := body["args"].(map[string]any)
				out, err = runCpanelUapi(cfg, m, fn, sub)
			}
		case r.URL.Path == "/api/v1/shell/exec" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				c, _ := body["command"].(string)
				cwd, _ := body["cwd"].(string)
				tm, _ := body["timeoutMs"].(float64)
				out, err = runShellExec(cfg, c, cwd, tm)
			}
		default:
			sendJSON(w, 404, map[string]any{"error": "Not found."})
			return
		}
		if err != nil {
			sendJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		sendJSON(w, 200, out)
	})

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", f.Port))
	if err != nil {
		return err
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	ready, _ := json.Marshal(map[string]any{"ready": true, "port": actualPort, "pid": os.Getpid(), "keyHash": sha256Hex(apiKey)})
	fmt.Println(string(ready))
	return http.Serve(ln, mux)
}

func runStart(f flags) error {
	if f.Background && !f.BgChild {
		return launchBackground(f)
	}
	if err := ensureDirs(); err != nil {
		return err
	}
	if f.BgChild {
		writeBgStatus(bgStatus{Status: "starting", PID: os.Getpid()})
	} else if stopExistingSession() {
		fmt.Println("[fik] Stopped previous session.")
	}
	apiKey := randomAPIKey()
	expectedKeyHash := sha256Hex(apiKey)
	mode := "full"
	if f.ReadOnly {
		mode = "read-only"
	} else if f.NoShell {
		mode = "no-shell"
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"serve", "--port", strconv.Itoa(f.Port), "--home", f.Home}
	if f.ReadOnly {
		args = append(args, "--read-only")
	}
	if f.NoShell {
		args = append(args, "--no-shell")
	}
	srvLogFile, err := os.OpenFile(serverLogFilePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = srvLogFile.Close()
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = srvLogFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(), "FIK_API_KEY="+apiKey)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = srvLogFile.Close()
		_ = logFile.Close()
		return err
	}
	_ = srvLogFile.Close()
	_ = logFile.Close()

	var info struct {
		Port    int    `json:"port"`
		PID     int    `json:"pid"`
		KeyHash string `json:"keyHash"`
	}
	ready := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(serverLogFilePath)
		text := string(data)
		if nl := strings.IndexByte(text, '\n'); nl >= 0 {
			if err := json.Unmarshal([]byte(text[:nl]), &info); err != nil {
				killPID(cmd.Process.Pid)
				return err
			}
			ready = true
			break
		}
		if !processAlive(cmd.Process.Pid) {
			tail := readLogTail(logFilePath, 8)
			return fmt.Errorf("server exited early; check ~/.fik/fik.log\n%s", tail)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		killPID(cmd.Process.Pid)
		return errors.New("timed out starting local fik API/MCP server")
	}
	if info.KeyHash != expectedKeyHash {
		killPID(info.PID)
		return errors.New("local server key mismatch detected; aborting start")
	}
	localAuth := probeURLStatus(fmt.Sprintf("http://127.0.0.1:%d/mcp", info.Port), 4, apiKey)
	if !localAuth.OK {
		killPID(info.PID)
		return fmt.Errorf("local /mcp auth self-check failed (HTTP %d: %s); aborting start", localAuth.Status, localAuth.Err)
	}
	fmt.Printf("[fik] Local API + MCP server running on http://127.0.0.1:%d\n", info.Port)

	tunnelURL := fmt.Sprintf("http://127.0.0.1:%d", info.Port)
	tunnelPID := 0
	publicHealth := "local-only"
	if !f.NoTunnel {
		cfBin, err := resolveCloudflared()
		if err != nil {
			killPID(info.PID)
			return err
		}
		fmt.Println("[fik] Opening temporary Cloudflare quick tunnel...")
		tunnelURL, tunnelPID, err = startTunnel(cfBin, info.Port)
		if err != nil {
			killPID(info.PID)
			return err
		}
		check := probePublicHealth(tunnelURL)
		if check.OK {
			publicHealth = "ok"
			fmt.Printf("[fik] Public health check: OK (HTTP %d)\n", check.Status)
			authCheck := probePublicAuth(tunnelURL, apiKey)
			if authCheck.OK {
				fmt.Printf("[fik] Public auth check: OK (HTTP %d)\n", authCheck.Status)
			} else {
				ad := authCheck.Err
				if authCheck.Status > 0 {
					ad = fmt.Sprintf("HTTP %d", authCheck.Status)
				}
				fmt.Printf("[fik] Warning: Public auth check failed for %s/mcp (%s). Run \"fik doctor\" to inspect.\n", tunnelURL, ad)
			}
		} else {
			publicHealth = "unreachable"
			detail := check.Err
			if check.Status > 0 {
				detail = fmt.Sprintf("HTTP %d", check.Status)
			}
			fmt.Printf("[fik] Warning: Public health check failed for %s/health (%s). Tunnel may still be propagating or outbound HTTPS may be blocked. Run \"fik doctor\" to inspect.\n", tunnelURL, detail)
		}
	}

	bgMethod := ""
	sessName := ""
	workerPID := 0
	if f.BgChild {
		workerPID = os.Getpid()
		if prev := readBgStatus(); prev != nil && prev.Method != "" {
			bgMethod = prev.Method
			if bgMethod != "nohup" {
				sessName = bgSessionName
			}
		}
	}
	st := stateFile{
		Version:        version,
		Runtime:        "go",
		ServerPID:      info.PID,
		TunnelPID:      tunnelPID,
		WorkerPID:      workerPID,
		BackgroundMode: bgMethod,
		SessionName:    sessName,
		PublicHealth:   publicHealth,
		Port:           info.Port,
		Home:           f.Home,
		Mode:           mode,
		TunnelURL:      tunnelURL,
		MCPURL:         tunnelURL + "/mcp",
		APIURL:         tunnelURL + "/api/v1",
		APIKey:         apiKey,
		StartedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeState(st); err != nil {
		killPID(tunnelPID)
		killPID(info.PID)
		return err
	}
	if f.BgChild {
		writeBgStatus(bgStatus{Status: "running", PID: os.Getpid(), Method: bgMethod})
		runKeepaliveLoop(info.Port, true)
		return nil
	}
	printBanner(st)
	if f.Keepalive {
		fmt.Println("[fik] Keepalive active (silent ping every 60s). Press Ctrl+C to return to shell; fik stays running.")
		runKeepaliveLoop(info.Port, false)
	}
	return nil
}

func runKeepaliveLoop(port int, silent bool) {
	if silent {
		signal.Ignore(syscall.SIGHUP)
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	client := &http.Client{Timeout: 5 * time.Second}
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/health", port)
	for {
		select {
		case <-sigCh:
			return
		case <-ticker.C:
			if resp, err := client.Get(healthURL); err == nil {
				_ = resp.Body.Close()
			}
			if !silent {
				_, _ = os.Stdout.Write([]byte{0})
			}
		}
	}
}

func runDoctor() {
	fmt.Printf("fik doctor (v%s, go %s, %s/%s)\n\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	home, _ := os.UserHomeDir()
	localBin := filepath.Join(home, ".local", "bin")
	inPath := false
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p == localBin {
			inPath = true
			break
		}
	}
	if inPath {
		fmt.Println("[OK] ~/.local/bin in PATH: yes")
	} else {
		fmt.Println(`[WARN] ~/.local/bin in PATH: no (add export PATH="$HOME/.local/bin:$PATH")`)
	}

	testURL := "https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh"
	if _, err := exec.LookPath("curl"); err == nil {
		v4 := probeURLStatus(testURL, 8)
		if v4.OK {
			fmt.Printf("[OK] GitHub reachability (curl -4): HTTP %d\n", v4.Status)
		} else {
			fmt.Printf("[FAIL] GitHub reachability (curl -4): %s (HTTP %d)\n", v4.Err, v4.Status)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, _ := exec.CommandContext(ctx, "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "5", "--max-time", "8", testURL).Output()
		cancel()
		code := strings.TrimSpace(string(out))
		if code == "200" {
			fmt.Println("[OK] GitHub reachability (default curl): HTTP 200")
		} else {
			if code == "" {
				code = "failed"
			}
			fmt.Printf("[WARN] GitHub reachability (default curl): HTTP %s\n", code)
		}
	} else {
		fmt.Println("[WARN] curl not found")
	}

	cfFound := ""
	for _, bin := range []string{"cloudflared", filepath.Join(binDirPath, "cloudflared"), filepath.Join(localBin, "cloudflared"), "/usr/local/bin/cloudflared"} {
		if out, err := exec.Command(bin, "--version").CombinedOutput(); err == nil {
			cfFound = fmt.Sprintf("%s (%s)", bin, strings.Split(strings.TrimSpace(string(out)), "\n")[0])
			break
		}
	}
	if cfFound != "" {
		fmt.Printf("[OK] cloudflared: %s\n", cfFound)
	} else {
		fmt.Println("[WARN] cloudflared: not installed yet (downloads on start fik)")
	}

	bgTools := []string{}
	for _, t := range []string{"tmux", "screen", "nohup"} {
		if _, err := exec.LookPath(t); err == nil {
			bgTools = append(bgTools, t)
		}
	}
	if len(bgTools) > 0 {
		fmt.Printf("[OK] Background tools: %s\n", strings.Join(bgTools, ", "))
	} else {
		fmt.Println("[WARN] Background tools: none")
	}

	if _, err := os.Stat("/usr/bin/uapi"); err == nil {
		fmt.Println("[OK] cPanel uapi: available")
	} else if _, err := exec.LookPath("uapi"); err == nil {
		fmt.Println("[OK] cPanel uapi: available")
	} else {
		fmt.Println("[INFO] cPanel uapi: not found (non-cPanel host)")
	}

	st := readState()
	if st == nil {
		fmt.Println("[INFO] Active session: none")
		return
	}
	srvLive := processAlive(st.ServerPID)
	if srvLive {
		fmt.Printf("[OK] Local server PID %d: running\n", st.ServerPID)
	} else {
		fmt.Printf("[FAIL] Local server PID %d: stopped\n", st.ServerPID)
	}
	if st.TunnelPID > 0 {
		if processAlive(st.TunnelPID) {
			fmt.Printf("[OK] Tunnel PID %d: running\n", st.TunnelPID)
		} else {
			fmt.Printf("[FAIL] Tunnel PID %d: stopped\n", st.TunnelPID)
		}
	}
	if st.BackgroundMode != "" {
		sess := ""
		if st.SessionName != "" {
			sess = " (" + st.SessionName + ")"
		}
		fmt.Printf("[INFO] Background mode: %s%s\n", st.BackgroundMode, sess)
	}
	if srvLive {
		lc := probeURLStatus(fmt.Sprintf("http://127.0.0.1:%d/health", st.Port), 4, "")
		if lc.OK {
			fmt.Println("[OK] Local /health: HTTP 200")
		} else {
			fmt.Printf("[FAIL] Local /health: %s (HTTP %d)\n", lc.Err, lc.Status)
		}
		if st.APIKey != "" {
			la := probeURLStatus(fmt.Sprintf("http://127.0.0.1:%d/mcp", st.Port), 4, st.APIKey)
			if la.OK {
				fmt.Println("[OK] Local /mcp auth: HTTP 200")
			} else if la.Status == 401 {
				fmt.Println("[FAIL] Local /mcp auth: HTTP 401 (key mismatch — run \"start fik\")")
			} else {
				fmt.Printf("[FAIL] Local /mcp auth: %s (HTTP %d)\n", la.Err, la.Status)
			}
		}
	}
	if strings.HasPrefix(st.TunnelURL, "https://") {
		pc := probeURLStatus(st.TunnelURL+"/health", 6, "")
		if pc.OK {
			fmt.Println("[OK] Public /health: HTTP 200")
		} else {
			fmt.Printf("[FAIL] Public /health: %s (HTTP %d)\n", pc.Err, pc.Status)
		}
		if pc.OK && st.APIKey != "" {
			pa := probeURLStatus(st.TunnelURL+"/mcp", 6, st.APIKey)
			if pa.OK {
				fmt.Println("[OK] Public /mcp auth: HTTP 200")
			} else if pa.Status == 401 {
				fmt.Println("[FAIL] Public /mcp auth: HTTP 401 (proxy/tunnel rejected Authorization header)")
			} else {
				fmt.Printf("[FAIL] Public /mcp auth: %s (HTTP %d)\n", pa.Err, pa.Status)
			}
		}
	}
}

func removeIfMatches(p, marker string) bool {
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	if marker != "" && !strings.Contains(string(data), marker) {
		return false
	}
	return os.Remove(p) == nil
}

func runUninstall() {
	if stopExistingSession() {
		fmt.Println("[fik] Stopped running server and tunnel.")
	}
	home, _ := os.UserHomeDir()
	binDir := filepath.Join(home, ".local", "bin")
	if _, err := os.Stat(fikDirPath); err == nil {
		_ = os.RemoveAll(fikDirPath)
		fmt.Printf("[fik] Removed %s\n", fikDirPath)
	}
	if removeIfMatches(filepath.Join(binDir, "start"), "# fik-start-shim") {
		fmt.Printf("[fik] Removed %s\n", filepath.Join(binDir, "start"))
	}
	if removeIfMatches(filepath.Join(binDir, "uninstall"), "# fik-uninstall-shim") {
		fmt.Printf("[fik] Removed %s\n", filepath.Join(binDir, "uninstall"))
	}
	if removeIfMatches(filepath.Join(binDir, "fik"), "") {
		fmt.Printf("[fik] Removed %s\n", filepath.Join(binDir, "fik"))
	}
	for _, name := range []string{"fik", "start", "uninstall"} {
		linkPath := filepath.Join("/usr/local/bin", name)
		expected := filepath.Join(binDir, name)
		if info, err := os.Lstat(linkPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(linkPath); err == nil && target == expected {
				if err := os.Remove(linkPath); err == nil {
					fmt.Printf("[fik] Removed %s\n", linkPath)
				}
			}
		}
	}
	fmt.Println("[fik] Uninstalled cleanly.")
}

func runLogs(f flags) error {
	targets := map[string]string{
		"audit":  auditLogFilePath,
		"server": serverLogFilePath,
		"tunnel": tunnelLogFilePath,
		"bg":     bgLogFilePath,
		"fik":    logFilePath,
	}
	key := f.LogTarget
	if key == "" {
		key = "audit"
	}
	filePath, ok := targets[key]
	if !ok {
		return fmt.Errorf("unknown log target: %s (use audit, server, tunnel, bg, or fik)", key)
	}
	if _, err := os.Stat(filePath); err != nil {
		fmt.Printf("[fik] No %s log entries yet (%s).\n", key, filePath)
		return nil
	}
	lines := f.LogLines
	if lines <= 0 {
		lines = 50
	}
	content := readLogTail(filePath, lines)
	if content == "" {
		fmt.Printf("[fik] %s log is empty (%s).\n", key, filePath)
		return nil
	}
	fmt.Println(content)
	return nil
}

func runUpdate() error {
	rt := os.Getenv("FIK_RUNTIME")
	if rt == "" {
		rt = "go"
	}
	installURL := "https://raw.githubusercontent.com/Andijabir/Fik/main/install.sh"
	fmt.Printf("[fik] Updating fik (runtime: %s)...\n", rt)
	script := strings.Join([]string{
		"tmp=$(mktemp) || exit 1",
		`trap 'rm -f "$tmp"' EXIT`,
		"if command -v curl >/dev/null 2>&1; then",
		`  curl -4 -fSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp" || curl -fSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp"`,
		"elif command -v wget >/dev/null 2>&1; then",
		`  wget -qO "$tmp" "$1"`,
		"else",
		`  echo "[fik] Error: curl or wget is required to update." >&2`,
		"  exit 1",
		"fi",
		`if command -v bash >/dev/null 2>&1; then bash "$tmp"; else sh "$tmp"; fi`,
	}, "\n")
	cmd := exec.Command("sh", "-c", script, "_", installURL)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	cmd.Env = append(os.Environ(), "FIK_RUNTIME="+rt)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("update failed: %w", err)
	}
	if st := readState(); st != nil && processAlive(st.ServerPID) {
		fmt.Println(`[fik] Active session is still running the previous version. Run "start fik" to restart with the updated CLI.`)
	}
	return nil
}

func main() {
	initPaths()
	cmd, f, err := parseArgs(os.Args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[fik] Error: %v\n", err)
		os.Exit(1)
	}
	switch cmd {
	case "version":
		fmt.Printf("fik v%s (go)\n", version)
	case "help":
		fmt.Printf(`fik v%s (go) - Instant MCP + REST API bridge for your web host
Repo: %s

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
`, version, repoURL)
	case "serve":
		err = runServe(f)
	case "stop":
		if stopExistingSession() {
			fmt.Println("[fik] Stopped running server and tunnel.")
		} else {
			fmt.Println("[fik] No active session found.")
		}
	case "uninstall":
		runUninstall()
	case "doctor":
		runDoctor()
	case "logs":
		err = runLogs(f)
	case "update":
		err = runUpdate()
	case "status":
		st := readState()
		if st == nil || !processAlive(st.ServerPID) {
			fmt.Println(`[fik] Not running. Run "start fik" to spin up a new API + MCP tunnel.`)
			os.Exit(1)
		}
		tStatus := "local-only"
		if st.TunnelPID > 0 {
			if processAlive(st.TunnelPID) {
				tStatus = "active"
			} else {
				tStatus = `down (run "start fik" to renew)`
			}
		}
		fmt.Printf("[fik] Running (mode: %s, root: %s)\n", st.Mode, st.Home)
		fmt.Printf("      MCP URL: %s\n", st.MCPURL)
		fmt.Printf("      API URL: %s\n", st.APIURL)
		fmt.Printf("      Tunnel:  %s\n", tStatus)
		if st.BackgroundMode != "" {
			sess := ""
			if st.SessionName != "" {
				sess = ": " + st.SessionName
			}
			fmt.Printf("      Session: background (%s%s)\n", st.BackgroundMode, sess)
		}
		fmt.Printf("      Started: %s\n", st.StartedAt)
		if f.ShowKey {
			fmt.Printf("      API Key: %s\n", st.APIKey)
		} else {
			fmt.Println("      API Key: (hidden — pass --show-key to display)")
		}
	default:
		err = runStart(f)
		if err != nil && f.BgChild {
			writeBgStatus(bgStatus{Status: "error", PID: os.Getpid(), Error: err.Error()})
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[fik] Error: %v\n", err)
		os.Exit(1)
	}
}
