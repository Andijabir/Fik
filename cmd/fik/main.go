// fik v1.0.0 - Zero-dependency standalone Go CLI exposing any web host as an
// authenticated MCP server and REST API over a temporary Cloudflare Quick Tunnel.
// Build: go build -o fik ./cmd/fik
package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	version        = "1.0.0"
	repoURL        = "https://github.com/Andijabir/Fik"
	maxBodyBytes   = 1024 * 1024
	maxReadBytes   = 512 * 1024
	maxShellOutput = 128 * 1024
)

var (
	uapiIdentRe   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	uapiKeyRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	tunnelURLRe   = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)
	fikDirPath    string
	binDirPath    string
	stateFilePath     string
	logFilePath       string
	serverLogFilePath string
	tunnelLogFilePath string
)

type config struct {
	APIKey   string
	ReadOnly bool
	NoShell  bool
	Home     string
}

type flags struct {
	ReadOnly bool
	NoShell  bool
	NoTunnel bool
	ShowKey  bool
	Port     int
	Home     string
	Key      string
}

type stateFile struct {
	Version   string `json:"version"`
	Runtime   string `json:"runtime"`
	ServerPID int    `json:"serverPid"`
	TunnelPID int    `json:"tunnelPid"`
	Port      int    `json:"port"`
	Home      string `json:"home"`
	Mode      string `json:"mode"`
	TunnelURL string `json:"tunnelUrl"`
	MCPURL    string `json:"mcpUrl"`
	APIURL    string `json:"apiUrl"`
	APIKey    string `json:"apiKey"`
	StartedAt string `json:"startedAt"`
}

func initPaths() {
	home, _ := os.UserHomeDir()
	fikDirPath = filepath.Join(home, ".fik")
	binDirPath = filepath.Join(fikDirPath, "bin")
	stateFilePath = filepath.Join(fikDirPath, "state.json")
	logFilePath = filepath.Join(fikDirPath, "fik.log")
	serverLogFilePath = filepath.Join(fikDirPath, "server.log")
	tunnelLogFilePath = filepath.Join(fikDirPath, "tunnel.log")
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

func stopExistingSession() bool {
	st := readState()
	if st == nil {
		return false
	}
	had := processAlive(st.TunnelPID) || processAlive(st.ServerPID)
	killPID(st.TunnelPID)
	killPID(st.ServerPID)
	_ = os.Remove(stateFilePath)
	return had
}

func randomAPIKey() string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return "fik_" + base64.RawURLEncoding.EncodeToString(buf)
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
	if realProbe, err := filepath.EvalSymlinks(probe); err == nil {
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
		{"name": "fs_list", "description": "List files and directories inside the confined host root.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "additionalProperties": false}},
		{"name": "fs_read", "description": "Read a UTF-8 file inside the confined host root (capped at 512 KB).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}, "additionalProperties": false}},
	}
	if !cfg.ReadOnly {
		tools = append(tools,
			map[string]any{"name": "fs_write", "description": "Create or overwrite a UTF-8 file inside the confined host root.",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}}, "required": []string{"path", "content"}, "additionalProperties": false}},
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
	case "fs_list":
		return runFsList(cfg, str("path"))
	case "fs_read":
		return runFsRead(cfg, str("path"))
	case "fs_write":
		return runFsWrite(cfg, str("path"), str("content"))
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

func handleMcpRPC(cfg config, payload map[string]any) map[string]any {
	if payload["jsonrpc"] != "2.0" {
		return map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "Invalid JSON-RPC 2.0 request."}}
	}
	id := payload["id"]
	method, _ := payload["method"].(string)
	params, _ := payload["params"].(map[string]any)
	switch method {
	case "initialize":
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
			"protocolVersion": "2025-03-26",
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
		{"curl", "-fL", "--show-error", "--connect-timeout", "20", "--retry", "2", url, "-o", dest},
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
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) != "cloudflared" {
			continue
		}
		target := filepath.Join(destDir, "cloudflared")
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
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
	fmt.Printf("Mode:     %s  |  Root: %s\n\n", st.Mode, st.Home)
	fmt.Println("Agent Config (JSON):")
	fmt.Println(string(cfgJSON))
	fmt.Println(border)
	fmt.Println("Link expired? Just run `start fik` again for a new key & tunnel.")
	fmt.Println("Stop anytime with: fik stop   |   Check status with: fik status")
	fmt.Println()
}

func parseArgs(argv []string) (string, flags, error) {
	home, _ := os.UserHomeDir()
	cmd := "start"
	f := flags{Home: home}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "start", "stop", "status", "restart", "uninstall", "help", "serve", "version":
			cmd = tok
		case "fik":
		case "--read-only":
			f.ReadOnly = true
		case "--no-shell":
			f.NoShell = true
		case "--no-tunnel":
			f.NoTunnel = true
		case "--show-key":
			f.ShowKey = true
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
	apiKey := f.Key
	if apiKey == "" {
		apiKey = randomAPIKey()
	}
	cfg := config{APIKey: apiKey, ReadOnly: f.ReadOnly, NoShell: f.NoShell, Home: f.Home}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && r.Method == http.MethodGet {
			sendJSON(w, 200, map[string]any{"ok": true, "service": "fik"})
			return
		}
		if !verifyBearer(r, cfg.APIKey) {
			sendJSON(w, 401, map[string]any{"error": "Unauthorized. Provide Authorization: Bearer <api_key>."})
			return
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
			sendJSON(w, 200, map[string]any{"name": "fik-host", "version": version, "transport": "streamable-http", "tools": names})
			return
		case r.URL.Path == "/mcp" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				sendJSON(w, 400, map[string]any{"error": bErr.Error()})
				return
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
		case r.URL.Path == "/api/v1/fs/list" && r.Method == http.MethodGet:
			out, err = runFsList(cfg, r.URL.Query().Get("path"))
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
	ready, _ := json.Marshal(map[string]any{"ready": true, "port": actualPort, "pid": os.Getpid()})
	fmt.Println(string(ready))
	return http.Serve(ln, mux)
}

func runStart(f flags) error {
	if err := ensureDirs(); err != nil {
		return err
	}
	if stopExistingSession() {
		fmt.Println("[fik] Stopped previous session.")
	}
	apiKey := randomAPIKey()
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
	args := []string{"serve", "--port", strconv.Itoa(f.Port), "--home", f.Home, "--key", apiKey}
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
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = srvLogFile.Close()
		_ = logFile.Close()
		return err
	}
	_ = srvLogFile.Close()
	_ = logFile.Close()

	var info struct {
		Port int `json:"port"`
		PID  int `json:"pid"`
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
	fmt.Printf("[fik] Local API + MCP server running on http://127.0.0.1:%d\n", info.Port)

	tunnelURL := fmt.Sprintf("http://127.0.0.1:%d", info.Port)
	tunnelPID := 0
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
	}

	st := stateFile{
		Version:   version,
		Runtime:   "go",
		ServerPID: info.PID,
		TunnelPID: tunnelPID,
		Port:      info.Port,
		Home:      f.Home,
		Mode:      mode,
		TunnelURL: tunnelURL,
		MCPURL:    tunnelURL + "/mcp",
		APIURL:    tunnelURL + "/api/v1",
		APIKey:    apiKey,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeState(st); err != nil {
		killPID(tunnelPID)
		killPID(info.PID)
		return err
	}
	printBanner(st)
	return nil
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
	fmt.Println("[fik] Uninstalled cleanly.")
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
		fmt.Printf("fik v%s (go) - Instant MCP + REST API bridge for your web host\nRepo: %s\n\nUsage:\n  start fik [options]\n  fik stop | status [--show-key] | restart | uninstall | version\n", version, repoURL)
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
		fmt.Printf("      Started: %s\n", st.StartedAt)
		if f.ShowKey {
			fmt.Printf("      API Key: %s\n", st.APIKey)
		} else {
			fmt.Println("      API Key: (hidden — pass --show-key to display)")
		}
	default:
		err = runStart(f)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[fik] Error: %v\n", err)
		os.Exit(1)
	}
}
