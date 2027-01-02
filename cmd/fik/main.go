// fik v1.5.1 - Zero-dependency standalone Go CLI exposing any web host as an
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
	"math/big"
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
	"sync"
	"syscall"
	"time"
)

const (
	version               = "1.5.1"
	repoURL               = "https://github.com/Andijabir/Fik"
	bgSessionName         = "fik-session"
	kaSessionName         = "fik-keepalive"
	maxBodyBytes          = 1024 * 1024
	maxReadBytes          = 512 * 1024
	maxShellOutput        = 128 * 1024
	maxSearchFiles        = 2000
	maxActivityLogs       = 200
	uiSessionTTL            = 24 * time.Hour
	uiMinPasswordLen        = 6
	uiStartupCodeTTL        = 5 * time.Minute
	uiLockoutThreshold      = 5
	uiLockoutResetWindow    = 15 * time.Minute
	defaultMaxLifetimeMin   = 240
	maxLifetimeLimitMin     = 1440
)

var (
	uapiIdentRe       = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	uapiKeyRe         = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	tunnelURLRe       = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)
	procLineRe        = regexp.MustCompile(`^(\d+)\s+(\S+)\s+(\S+)\s+(.*)$`)
	noSudoRe              = regexp.MustCompile(`(?i)(?:^|[;&|(\n\x60]\s*)(sudo|su|doas|pkexec|visudo)(?:$|\s|[;&|)])`)
	noRootCmdRe           = regexp.MustCompile(`(?i)(?:^|[;&|(\n\x60]\s*)(chown|useradd|usermod|userdel|groupadd|passwd|mount|umount|systemctl|service|iptables|ufw|apt|apt-get|yum|dnf|apk|pacman|reboot|shutdown|poweroff|mkfs(?:\.[a-z0-9]+)?|fdisk)(?:$|\s|[;&|)])`)
	noRootSysPathRe       = regexp.MustCompile(`(?i)(?:\s|^)(/etc|/boot|/sbin|/proc|/sys|/dev/(?:sd|nvme|vd|hd))(?:/|\s|$)`)
	noRootRmRootRe        = regexp.MustCompile(`(?i)(rm\s+[^\n]*\s+/(?:\s|$|\*))`)
	safeSysinfoTargetRe   = regexp.MustCompile(`(?i)/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg))(?:\s|$|[;&|)])`)
	safeSysinfoWriteRe    = regexp.MustCompile(`(?i)(?:>\s*/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg)))|(?:(?:^|[;&|(\n\x60]\s*)(?:tee|rm|mv|cp|chmod|chown|truncate|dd|ln|sed\s+-i)\b[^;&|\n]*/(?:etc/os-release|proc/(?:meminfo|cpuinfo|version|uptime|loadavg)))`)
	safeSystemctlVerRe    = regexp.MustCompile(`(?i)(?:^|[;&|(\n\x60]\s*)systemctl\s+--version(?:\s|$|[;&|)])`)
	systemctlVerInlineRe  = regexp.MustCompile(`(?i)systemctl\s+--version`)
	whitespaceRe          = regexp.MustCompile(`\s+`)
	ctrlCharRe            = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	noRootPathRe          = regexp.MustCompile(`(?:^|\s)/root(?:/|\s|$)`)
	skipSearchDirs        = map[string]bool{"node_modules": true, ".git": true, ".hg": true, ".svn": true}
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
	NoSudo   bool
	NoRoot   bool
	Home     string
}

type permissionsState struct {
	ReadOnly bool `json:"readOnly"`
	NoShell  bool `json:"noShell"`
	NoSudo   bool `json:"noSudo"`
	NoRoot   bool `json:"noRoot"`
}

type flags struct {
	ReadOnly       bool
	AllowWrite     bool
	NoShell        bool
	NoSudo         bool
	AllowSudo      bool
	NoRoot         bool
	AllowRoot      bool
	MaxLifetimeMin int
	NoTunnel       bool
	Keepalive      bool
	Background     bool
	BgChild        bool
	ShowKey        bool
	Port           int
	ExplicitHome   bool
	Home           string
	Key            string
	LogTarget      string
	LogLines       int
}

type stateFile struct {
	Version           string            `json:"version"`
	Runtime           string            `json:"runtime"`
	ServerPID         int               `json:"serverPid"`
	TunnelPID         int               `json:"tunnelPid"`
	WorkerPID         int               `json:"workerPid,omitempty"`
	KeepalivePID      int               `json:"keepalivePid,omitempty"`
	KeepaliveMode     string            `json:"keepaliveMode,omitempty"`
	BackgroundMode    string            `json:"backgroundMode,omitempty"`
	SessionName       string            `json:"sessionName,omitempty"`
	PublicHealth      string            `json:"publicHealth,omitempty"`
	Port              int               `json:"port"`
	Home              string            `json:"home"`
	Mode              string            `json:"mode"`
	TunnelURL         string            `json:"tunnelUrl"`
	UIURL             string            `json:"uiUrl,omitempty"`
	UIPassword        string            `json:"uiPassword,omitempty"`
	UIPasswordChanged bool              `json:"uiPasswordChanged,omitempty"`
	Permissions       *permissionsState `json:"permissions,omitempty"`
	MCPURL            string            `json:"mcpUrl"`
	APIURL            string            `json:"apiUrl"`
	APIKey            string            `json:"apiKey"`
	StartedAt         string            `json:"startedAt"`
	ExpiresAt         string            `json:"expiresAt,omitempty"`
}

type uiSession struct {
	CSRF               string
	ExpiresAt          time.Time
	MustChangePassword bool
}

type activityEntry struct {
	Time       string `json:"time"`
	Status     int    `json:"status"`
	DurationMs int64  `json:"durationMs"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Action     string `json:"action"`
	Command    string `json:"command"`
	Blocked       bool   `json:"blocked"`
	Error         string `json:"error"`
	IP            string `json:"ip"`
	Mode          string `json:"mode"`
	ReadOnly      bool   `json:"readOnly"`
	NoRoot        bool   `json:"noRoot"`
	HostRoot      string `json:"hostRoot"`
	EffectiveUser string `json:"effectiveUser"`
}

type dropIDs struct {
	UID  int
	GID  int
	User string
	Home string
}

type fsWorkerRequest struct {
	Op            string `json:"op"`
	Home          string `json:"home"`
	Rel           string `json:"rel"`
	Content       string `json:"content,omitempty"`
	Query         string `json:"query,omitempty"`
	SearchContent bool   `json:"searchContent,omitempty"`
	MaxResults    int    `json:"maxResults,omitempty"`
	Search        string `json:"search,omitempty"`
	Replace       string `json:"replace,omitempty"`
	ReplaceAll    bool   `json:"replaceAll,omitempty"`
	Recursive     bool   `json:"recursive,omitempty"`
	Lines         int    `json:"lines,omitempty"`
}

type fsWorkerResponse struct {
	OK     bool           `json:"ok"`
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

type runtimeState struct {
	mu                   sync.Mutex
	cfg                  config
	uiSalt               string
	uiPassHash           string
	passwordChanged      bool
	adminName            string
	startupCodeExpiresAt time.Time
	uiSessions           map[string]uiSession
	authFailCount        int
	authLockUntil        time.Time
	authLastFailAt       time.Time
	sessionExpiresAt     time.Time
	activity             []activityEntry
	kaMode               string
	kaStop               chan struct{}
	kaPID                int
	kaLastPingAt         string
	kaPingCount          int
	port                 int
	onShutdown           func(reason string)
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
	killPID(st.KeepalivePID)
	killPID(st.TunnelPID)
	killPID(st.ServerPID)
	stopBackgroundSession(st)
	_ = exec.Command("tmux", "kill-session", "-t", kaSessionName).Start()
	_ = exec.Command("screen", "-S", kaSessionName, "-X", "quit").Start()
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

func randomHex(numBytes int) string {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func generateUIPassword() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func hashUIPassword(salt, password string) string {
	return sha256Hex(salt + ":" + password)
}

func secureEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func (rt *runtimeState) verifyUIPasswordLocked(candidate string) bool {
	if candidate == "" || rt.uiPassHash == "" {
		return false
	}
	return secureEqual(hashUIPassword(rt.uiSalt, candidate), rt.uiPassHash)
}

func isHTTPSRequest(r *http.Request) bool {
	if strings.Contains(strings.ToLower(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), "https")
}

func (rt *runtimeState) getUISession(r *http.Request) (string, uiSession, bool) {
	c, err := r.Cookie("fik_ui")
	if err != nil || c.Value == "" {
		return "", uiSession{}, false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	sess, ok := rt.uiSessions[c.Value]
	if !ok {
		return "", uiSession{}, false
	}
	if time.Now().After(sess.ExpiresAt) {
		delete(rt.uiSessions, c.Value)
		return "", uiSession{}, false
	}
	return c.Value, sess, true
}

func isRunningAsRoot() bool {
	return os.Geteuid() == 0
}

func getEffectiveUser(cfg config) string {
	if isRunningAsRoot() {
		if cfg.NoRoot {
			return "nobody"
		}
		return "root"
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return strconv.Itoa(os.Getuid())
}

func isWorldAccessibleDir(dirPath string) bool {
	st, err := os.Stat(dirPath)
	if err != nil {
		return false
	}
	return st.IsDir() && (st.Mode().Perm()&0o005) == 0o005
}

func isDirWritableByIDs(dirPath string, uid, gid int) bool {
	st, err := os.Stat(dirPath)
	if err != nil || !st.IsDir() {
		return false
	}
	statT, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	mode := st.Mode().Perm()
	if int(statT.Uid) == uid && (mode&0o300) == 0o300 {
		return true
	}
	if int(statT.Gid) == gid && (mode&0o030) == 0o030 {
		return true
	}
	return (mode & 0o003) == 0o003
}

func isHostRootWritable(cfg config) bool {
	if cfg.Home == "" {
		return false
	}
	if isRunningAsRoot() && cfg.NoRoot {
		drop, err := resolveUnprivilegedIDs()
		if err != nil {
			return false
		}
		return isDirWritableByIDs(cfg.Home, drop.UID, drop.GID)
	}
	probe, err := os.CreateTemp(cfg.Home, ".fik-write-check-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

func ensureWritableWorkspace(drop dropIDs) string {
	preferred := "/tmp/fik-workspace"
	if lst, err := os.Lstat(preferred); err == nil {
		statT, ok := lst.Sys().(*syscall.Stat_t)
		if ok && (lst.Mode()&os.ModeSymlink) == 0 && lst.IsDir() && (statT.Uid == 0 || int(statT.Uid) == drop.UID) {
			if os.Chown(preferred, drop.UID, drop.GID) == nil && os.Chmod(preferred, 0o700) == nil {
				return preferred
			}
		}
	} else if os.IsNotExist(err) {
		if os.Mkdir(preferred, 0o700) == nil && os.Chown(preferred, drop.UID, drop.GID) == nil && os.Chmod(preferred, 0o700) == nil {
			return preferred
		}
	}
	uniqueDir, err := os.MkdirTemp("/tmp", "fik-workspace-")
	if err != nil {
		return ""
	}
	if os.Chown(uniqueDir, drop.UID, drop.GID) != nil || os.Chmod(uniqueDir, 0o700) != nil {
		_ = os.RemoveAll(uniqueDir)
		return ""
	}
	return uniqueDir
}

func resolveDefaultHostRoot(noRoot, readOnly bool) string {
	home, _ := os.UserHomeDir()
	if isRunningAsRoot() && noRoot && filepath.Clean(home) == "/root" {
		candidate := ""
		if cwd, err := os.Getwd(); err == nil {
			cwd = filepath.Clean(cwd)
			if cwd != "/" && cwd != "/root" && !strings.HasPrefix(cwd, "/root/") && isWorldAccessibleDir(cwd) {
				candidate = cwd
			}
		}
		if candidate == "" && isWorldAccessibleDir("/content") {
			candidate = "/content"
		}
		if candidate == "" && isWorldAccessibleDir("/tmp") {
			candidate = "/tmp"
		}
		if !readOnly {
			if drop, err := resolveUnprivilegedIDs(); err == nil {
				if candidate == "" || candidate == "/tmp" || !isDirWritableByIDs(candidate, drop.UID, drop.GID) {
					if ws := ensureWritableWorkspace(drop); ws != "" {
						return ws
					}
				}
			}
		}
		if candidate != "" {
			return candidate
		}
	}
	return home
}

func resolveUnprivilegedIDs() (dropIDs, error) {
	if u, err := user.Lookup("nobody"); err == nil {
		uid, errU := strconv.Atoi(u.Uid)
		gid, errG := strconv.Atoi(u.Gid)
		if errU == nil && errG == nil && uid > 0 && gid > 0 {
			home := u.HomeDir
			if home == "" {
				home = "/nonexistent"
			}
			return dropIDs{UID: uid, GID: gid, User: u.Username, Home: home}, nil
		}
	}
	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "nobody:") {
				parts := strings.Split(line, ":")
				if len(parts) >= 6 {
					uid, errU := strconv.Atoi(parts[2])
					gid, errG := strconv.Atoi(parts[3])
					if errU == nil && errG == nil && uid > 0 && gid > 0 {
						home := parts[5]
						if home == "" {
							home = "/nonexistent"
						}
						return dropIDs{UID: uid, GID: gid, User: "nobody", Home: home}, nil
					}
				}
			}
		}
	}
	return dropIDs{UID: 65534, GID: 65534, User: "nobody", Home: "/nonexistent"}, nil
}

func getDropIDsIfNeeded(cfg config) *dropIDs {
	if !isRunningAsRoot() || !cfg.NoRoot {
		return nil
	}
	ids, err := resolveUnprivilegedIDs()
	if err != nil {
		return nil
	}
	return &ids
}

func buildSafeChildEnv(home string, drop *dropIDs) []string {
	out := make([]string, 0, len(os.Environ())+4)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "FIK_API_KEY=") ||
			strings.HasPrefix(kv, "FIK_UI_PASSWORD=") ||
			strings.HasPrefix(kv, "HOME=") ||
			strings.HasPrefix(kv, "USER=") ||
			strings.HasPrefix(kv, "LOGNAME=") {
			continue
		}
		out = append(out, kv)
	}
	if drop != nil {
		out = append(out, "HOME="+drop.Home, "USER="+drop.User, "LOGNAME="+drop.User)
	} else if home != "" {
		out = append(out, "HOME="+home)
	}
	return out
}

func parseMaxLifetime(f flags) time.Duration {
	if raw := strings.TrimSpace(os.Getenv("FIK_MAX_LIFETIME_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= maxLifetimeLimitMin*60 {
			return time.Duration(n) * time.Second
		}
	}
	mins := f.MaxLifetimeMin
	if mins <= 0 {
		mins = defaultMaxLifetimeMin
	}
	if mins > maxLifetimeLimitMin {
		mins = maxLifetimeLimitMin
	}
	return time.Duration(mins) * time.Minute
}

func parseStartupCodeTTL() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("FIK_STARTUP_CODE_TTL_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 86400 {
			return time.Duration(n) * time.Second
		}
	}
	return uiStartupCodeTTL
}

func runFsOpAsDropped(cfg config, req fsWorkerRequest, drop *dropIDs) (map[string]any, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "__fs-worker")
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Env = buildSafeChildEnv(cfg.Home, drop)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(drop.UID),
			Gid:    uint32(drop.GID),
			Groups: []uint32{},
		},
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	var resp fsWorkerResponse
	if jsonErr := json.Unmarshal(stdout.Bytes(), &resp); jsonErr == nil {
		if !resp.OK {
			msg := resp.Error
			if msg == "" {
				msg = "filesystem operation failed"
			}
			return nil, errors.New(msg)
		}
		return resp.Result, nil
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, errors.New(msg)
	}
	return nil, errors.New("invalid response from privilege-dropped fs worker")
}

func (rt *runtimeState) checkGlobalLockoutLocked() int {
	now := time.Now()
	if !rt.authLockUntil.IsZero() && now.Before(rt.authLockUntil) {
		rem := int(time.Until(rt.authLockUntil).Seconds() + 0.999)
		if rem < 1 {
			rem = 1
		}
		return rem
	}
	if !rt.authLastFailAt.IsZero() && now.Sub(rt.authLastFailAt) > uiLockoutResetWindow {
		rt.authFailCount = 0
		rt.authLockUntil = time.Time{}
		rt.authLastFailAt = time.Time{}
	}
	return 0
}

func (rt *runtimeState) recordGlobalAuthFailureLocked() int {
	now := time.Now()
	if !rt.authLastFailAt.IsZero() && now.Sub(rt.authLastFailAt) > uiLockoutResetWindow {
		rt.authFailCount = 0
	}
	rt.authFailCount++
	rt.authLastFailAt = now
	var lockDur time.Duration
	if rt.authFailCount >= uiLockoutThreshold*3 {
		lockDur = 900 * time.Second
	} else if rt.authFailCount >= uiLockoutThreshold*2 {
		lockDur = 300 * time.Second
	} else if rt.authFailCount >= uiLockoutThreshold {
		lockDur = 60 * time.Second
	}
	if lockDur > 0 {
		rt.authLockUntil = now.Add(lockDur)
		return int(lockDur.Seconds())
	}
	return 0
}

func (rt *runtimeState) resetGlobalAuthFailuresLocked() {
	rt.authFailCount = 0
	rt.authLockUntil = time.Time{}
	rt.authLastFailAt = time.Time{}
}

func (rt *runtimeState) snapshotConfig() config {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.cfg
}

func (rt *runtimeState) recordActivity(entry activityEntry) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.activity = append([]activityEntry{entry}, rt.activity...)
	if len(rt.activity) > maxActivityLogs {
		rt.activity = rt.activity[:maxActivityLogs]
	}
}

func currentModeLabel(cfg config) string {
	if cfg.ReadOnly {
		return "read-only"
	}
	if cfg.NoShell {
		return "no-shell"
	}
	extras := []string{}
	if cfg.NoSudo {
		extras = append(extras, "no-sudo")
	}
	if cfg.NoRoot {
		extras = append(extras, "no-root")
	}
	if len(extras) > 0 {
		return "full (" + strings.Join(extras, ", ") + ")"
	}
	return "full"
}

func checkShellPolicy(cfg config, command string) string {
	if cfg.NoSudo {
		if m := noSudoRe.FindStringSubmatch(command); len(m) > 1 {
			return fmt.Sprintf("Command blocked by no-sudo policy (matched command: %s).", m[1])
		}
	}
	if cfg.NoRoot {
		sanitized := safeSystemctlVerRe.ReplaceAllStringFunc(command, func(match string) string {
			return systemctlVerInlineRe.ReplaceAllString(match, "true")
		})
		if safeSysinfoWriteRe.MatchString(command) {
			return "Command blocked by no-root policy (matched write to protected system path)."
		}
		sanitized = safeSysinfoTargetRe.ReplaceAllStringFunc(sanitized, func(match string) string {
			last := match[len(match)-1]
			if last == ' ' || last == '\t' || last == '\n' || last == ';' || last == '&' || last == '|' || last == ')' {
				return "__SAFE_SYSINFO__" + string(last)
			}
			return "__SAFE_SYSINFO__"
		})
		if m := noRootCmdRe.FindStringSubmatch(sanitized); len(m) > 1 {
			return fmt.Sprintf("Command blocked by no-root policy (matched command: %s).", m[1])
		}
		if m := noRootSysPathRe.FindStringSubmatch(sanitized); len(m) > 1 {
			return fmt.Sprintf("Command blocked by no-root policy (matched path: %s).", m[1])
		}
		if noRootRmRootRe.MatchString(sanitized) {
			return "Command blocked by no-root policy (matched pattern: rm /)."
		}
		home := cfg.Home
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		homeNorm := filepath.Clean(home)
		if homeNorm != "/root" && !strings.HasPrefix(homeNorm, "/root/") && noRootPathRe.MatchString(sanitized) {
			return fmt.Sprintf("Command blocked by no-root policy (matched path: /root outside host root %s).", homeNorm)
		}
	}
	return ""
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
	return secureEqual(candidate, expected)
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
		return "", "", fmt.Errorf("Path escapes the configured host root directory (%s). Pass --home <dir> to change it.", realRoot)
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
			return "", "", fmt.Errorf("Symlink target cannot be verified inside the configured host root directory (%s). Pass --home <dir> to change it.", realRoot)
		}
		if realProbe != realRoot && !strings.HasPrefix(realProbe, realRoot+string(filepath.Separator)) {
			return "", "", fmt.Errorf("Symlink escapes the configured host root directory (%s). Pass --home <dir> to change it.", realRoot)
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
			map[string]any{"name": "fs_write", "description": "Create or overwrite a UTF-8 file inside the confined host root (creates missing parent directories automatically).",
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
	return map[string]any{
		"hostname": hostname,
		"platform": runtime.GOOS,
		"arch":     runtime.GOARCH,
		"runtime":  "go " + runtime.Version(),
		"home":             cfg.Home,
		"hostRootWritable": isHostRootWritable(cfg),
		"effectiveUser":    getEffectiveUser(cfg),
		"mode":             currentModeLabel(cfg),
		"disk":             disk,
	}
}

func runFsWorker() error {
	if isRunningAsRoot() {
		return errors.New("refusing to run fs worker as root")
	}
	var req fsWorkerRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		return err
	}
	cfg := config{Home: req.Home, NoRoot: true}
	var res map[string]any
	var err error
	switch req.Op {
	case "fs_list":
		res, err = runFsList(cfg, req.Rel)
	case "fs_read":
		res, err = runFsRead(cfg, req.Rel)
	case "fs_write":
		res, err = runFsWrite(cfg, req.Rel, req.Content)
	case "fs_search":
		res, err = runFsSearch(cfg, req.Query, req.Rel, req.SearchContent, req.MaxResults)
	case "fs_patch":
		res, err = runFsPatch(cfg, req.Rel, req.Search, req.Replace, req.ReplaceAll)
	case "fs_delete":
		res, err = runFsDelete(cfg, req.Rel, req.Recursive)
	case "log_tail":
		res, err = runLogTail(cfg, req.Rel, req.Lines)
	default:
		err = fmt.Errorf("unknown fs worker op: %s", req.Op)
	}
	resp := fsWorkerResponse{OK: err == nil, Result: res}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			resp.Error = fmt.Sprintf("%s (host root: %s, effective user: nobody; pass --home <dir> to change it or disable no-root)", err.Error(), req.Home)
		} else {
			resp.Error = err.Error()
		}
	}
	return json.NewEncoder(os.Stdout).Encode(resp)
}

func runFsList(cfg config, rel string) (map[string]any, error) {
	if drop := getDropIDsIfNeeded(cfg); drop != nil {
		return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "fs_list", Home: cfg.Home, Rel: rel}, drop)
	}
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
	if drop := getDropIDsIfNeeded(cfg); drop != nil {
		return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "fs_read", Home: cfg.Home, Rel: rel}, drop)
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
	if drop := getDropIDsIfNeeded(cfg); drop != nil {
		return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "fs_write", Home: cfg.Home, Rel: rel, Content: content}, drop)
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
	if drop := getDropIDsIfNeeded(cfg); drop != nil {
		return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "fs_search", Home: cfg.Home, Query: query, Rel: rel, SearchContent: searchContent, MaxResults: maxResults}, drop)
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
	if drop := getDropIDsIfNeeded(cfg); drop != nil {
		return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "fs_patch", Home: cfg.Home, Rel: rel, Search: search, Replace: replace, ReplaceAll: replaceAll}, drop)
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
		if getDropIDsIfNeeded(cfg) != nil {
			return nil, errors.New(`Internal fik log shortcuts (fik, server, tunnel) are blocked when running as root with noRoot enabled because ~/.fik is owned by root. Run "fik logs <name>" on the host terminal, pass a log file path inside the host root, or start with --allow-root if you explicitly trust the agent.`)
		}
		target = p
		if _, err := os.Stat(target); err != nil {
			return map[string]any{"source": label, "lines": lines, "exists": false, "content": ""}, nil
		}
	} else {
		if drop := getDropIDsIfNeeded(cfg); drop != nil {
			return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "log_tail", Home: cfg.Home, Rel: key, Lines: lines}, drop)
		}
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

func runProcList(cfg config) map[string]any {
	drop := getDropIDsIfNeeded(cfg)
	username := ""
	if drop != nil {
		username = drop.User
	} else if u, err := user.Current(); err == nil {
		username = u.Username
	}
	args := []string{"-o", "pid=,pcpu=,pmem=,args="}
	if username != "" {
		args = []string{"-u", username, "-o", "pid=,pcpu=,pmem=,args="}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ps", args...)
	cmd.Env = buildSafeChildEnv(cfg.Home, drop)
	if drop != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(drop.UID),
				Gid:    uint32(drop.GID),
				Groups: []uint32{},
			},
		}
	}
	out, _ := cmd.Output()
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
	out := map[string]any{"user": username, "count": len(processes), "processes": processes}
	if drop != nil {
		out["note"] = fmt.Sprintf(`Filtered to effective user %q because Fik is running as root with noRoot enabled. Pass --allow-root to inspect all host processes.`, username)
	}
	return out
}

func runCronList(cfg config) (map[string]any, error) {
	if _, err := exec.LookPath("crontab"); err != nil {
		return map[string]any{"entries": []string{}, "note": "crontab command is not available on this host."}, nil
	}
	drop := getDropIDsIfNeeded(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "crontab", "-l")
	cmd.Env = buildSafeChildEnv(cfg.Home, drop)
	if drop != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(drop.UID),
				Gid:    uint32(drop.GID),
				Groups: []uint32{},
			},
		}
	}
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
	if drop := getDropIDsIfNeeded(cfg); drop != nil {
		return runFsOpAsDropped(cfg, fsWorkerRequest{Op: "fs_delete", Home: cfg.Home, Rel: rel, Recursive: recursive}, drop)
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
	} else if found, err := exec.LookPath("uapi"); err == nil {
		uapiBin = found
	} else {
		return nil, errors.New(`cPanel UAPI ("uapi") is not available on this host (not a cPanel environment or "uapi" is not in PATH).`)
	}
	argv := []string{"--output=json", mod, fn}
	for k, v := range args {
		if !uapiKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid UAPI parameter key: %s", k)
		}
		argv = append(argv, fmt.Sprintf("%s=%v", k, v))
	}
	drop := getDropIDsIfNeeded(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, uapiBin, argv...)
	cmd.Dir = cfg.Home
	cmd.Env = buildSafeChildEnv(cfg.Home, drop)
	if drop != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(drop.UID),
				Gid:    uint32(drop.GID),
				Groups: []uint32{},
			},
		}
	}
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
	if policyErr := checkShellPolicy(cfg, command); policyErr != "" {
		return nil, errors.New(policyErr)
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
	drop := getDropIDsIfNeeded(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Dir = cwd
	cmd.Env = buildSafeChildEnv(cfg.Home, drop)
	if drop != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(drop.UID),
				Gid:    uint32(drop.GID),
				Groups: []uint32{},
			},
		}
	}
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
		return runProcList(cfg), nil
	case "cron_list":
		return runCronList(cfg)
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

func sendHTML(w http.ResponseWriter, status int, html string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, html)
}

func renderWebUIHTML() string {
	return `<!doctype html>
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
</html>`
}

func summarizeCommandDetail(toolOrPath string, args map[string]any) string {
	if args == nil {
		return ""
	}
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	switch {
	case toolOrPath == "shell_exec" || toolOrPath == "/api/v1/shell/exec":
		cmd := strings.ReplaceAll(strings.ReplaceAll(str("command"), "\r", " "), "\n", " ")
		if len(cmd) > 240 {
			cmd = cmd[:240]
		}
		return cmd
	case toolOrPath == "fs_write" || toolOrPath == "fs_read" || toolOrPath == "fs_patch" ||
		toolOrPath == "fs_delete" || toolOrPath == "fs_list" || toolOrPath == "log_tail" ||
		strings.HasPrefix(toolOrPath, "/api/v1/fs/") || toolOrPath == "/api/v1/logs/tail":
		q := ""
		if qv := str("query"); qv != "" {
			q = `query="` + qv + `" `
		}
		res := strings.TrimSpace(q + str("path"))
		if len(res) > 200 {
			res = res[:200]
		}
		return res
	case toolOrPath == "cpanel_uapi" || toolOrPath == "/api/v1/cpanel/uapi":
		m := str("module")
		fn := str("func")
		if m != "" || fn != "" {
			return m + "." + fn
		}
	}
	return ""
}

func detectKeepaliveTools() map[string]bool {
	has := func(name string) bool {
		_, err := exec.LookPath(name)
		return err == nil
	}
	return map[string]bool{
		"tmux":   has("tmux"),
		"screen": has("screen"),
		"nohup":  has("nohup"),
	}
}

func (rt *runtimeState) stopKeepaliveWorkerLocked() {
	if rt.kaStop != nil {
		close(rt.kaStop)
		rt.kaStop = nil
	}
	if rt.kaPID > 0 {
		killPID(rt.kaPID)
		rt.kaPID = 0
	}
	_ = exec.Command("tmux", "kill-session", "-t", kaSessionName).Start()
	_ = exec.Command("screen", "-S", kaSessionName, "-X", "quit").Start()
}

func (rt *runtimeState) stopKeepaliveWorker() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.stopKeepaliveWorkerLocked()
	rt.kaMode = "off"
}

func (rt *runtimeState) applyKeepaliveMode(port int, mode string) error {
	switch mode {
	case "off", "ping", "tmux", "screen", "nohup":
	default:
		return errors.New("invalid keepalive mode; use off, ping, tmux, screen, or nohup")
	}
	rt.mu.Lock()
	rt.stopKeepaliveWorkerLocked()
	rt.kaMode = "off"

	if mode == "off" {
		rt.mu.Unlock()
		if st := readState(); st != nil {
			st.KeepalivePID = 0
			st.KeepaliveMode = "off"
			_ = writeState(*st)
		}
		return nil
	}

	healthURL := fmt.Sprintf("http://127.0.0.1:%d/health", port)
	if mode == "ping" {
		stopCh := make(chan struct{})
		rt.kaStop = stopCh
		rt.kaMode = "ping"
		rt.mu.Unlock()

		pingOnce := func() {
			client := &http.Client{Timeout: 5 * time.Second}
			resp, err := client.Get(healthURL)
			if err == nil {
				_ = resp.Body.Close()
				rt.mu.Lock()
				rt.kaLastPingAt = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
				rt.kaPingCount++
				rt.mu.Unlock()
			}
		}
		pingOnce()
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-ticker.C:
					pingOnce()
				}
			}
		}()
		if st := readState(); st != nil {
			st.KeepalivePID = 0
			st.KeepaliveMode = "ping"
			_ = writeState(*st)
		}
		return nil
	}

	avail := detectKeepaliveTools()
	if !avail[mode] {
		rt.mu.Unlock()
		return fmt.Errorf("%s is not installed on this host", mode)
	}
	pingCmd := fmt.Sprintf("while true; do curl -fsS --max-time 5 %s >/dev/null 2>&1 || true; sleep 60; done", healthURL)
	var cmd *exec.Cmd
	switch mode {
	case "tmux":
		cmd = exec.Command("tmux", "new-session", "-d", "-s", kaSessionName, "--", "sh", "-c", pingCmd)
	case "screen":
		cmd = exec.Command("screen", "-dmS", kaSessionName, "sh", "-c", pingCmd)
	default:
		cmd = exec.Command("nohup", "sh", "-c", pingCmd)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		rt.mu.Unlock()
		return err
	}
	pid := 0
	if mode == "nohup" && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	rt.kaPID = pid
	rt.kaMode = mode
	rt.kaLastPingAt = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	rt.kaPingCount++
	rt.mu.Unlock()
	if st := readState(); st != nil {
		st.KeepalivePID = pid
		st.KeepaliveMode = mode
		_ = writeState(*st)
	}
	return nil
}

func (rt *runtimeState) buildUIStatePayload(csrf string, mustChangePassword bool) map[string]any {
	st := readState()
	avail := detectKeepaliveTools()
	rt.mu.Lock()
	cfg := rt.cfg
	pwChanged := rt.passwordChanged
	adminName := rt.adminName
	startupExp := rt.startupCodeExpiresAt
	sessExp := rt.sessionExpiresAt
	kaMode := rt.kaMode
	kaPID := rt.kaPID
	kaLast := rt.kaLastPingAt
	kaCount := rt.kaPingCount
	rt.mu.Unlock()

	var pidOut any
	if kaPID > 0 {
		pidOut = kaPID
	}
	var lastOut any
	if kaLast != "" {
		lastOut = kaLast
	}
	var startupExpOut any
	if !pwChanged && !startupExp.IsZero() {
		startupExpOut = startupExp.UTC().Format(time.RFC3339)
	}
	expiresAt := ""
	remainingSec := 0
	if !sessExp.IsZero() {
		expiresAt = sessExp.UTC().Format(time.RFC3339)
		rem := int(time.Until(sessExp).Seconds())
		if rem > 0 {
			remainingSec = rem
		}
	}
	mcpURL := ""
	apiURL := ""
	startedAt := ""
	if st != nil {
		mcpURL = st.MCPURL
		apiURL = st.APIURL
		startedAt = st.StartedAt
	}
	return map[string]any{
		"ok":      true,
		"version": version,
		"mode":    currentModeLabel(cfg),
		"permissions": map[string]bool{
			"readOnly": cfg.ReadOnly,
			"noShell":  cfg.NoShell,
			"noSudo":   cfg.NoSudo,
			"noRoot":   cfg.NoRoot,
		},
		"runningAsRoot":        isRunningAsRoot(),
		"privilegesDropped":    isRunningAsRoot() && cfg.NoRoot,
		"effectiveUser":        getEffectiveUser(cfg),
		"adminName":            adminName,
		"passwordChanged":      pwChanged,
		"mustChangePassword":   mustChangePassword,
		"minPasswordLength":    uiMinPasswordLen,
		"startupCodeExpiresAt": startupExpOut,
		"expiresAt":            expiresAt,
		"remainingSec":         remainingSec,
		"keepalive": map[string]any{
			"mode":       kaMode,
			"pid":        pidOut,
			"lastPingAt": lastOut,
			"pingCount":  kaCount,
			"available":  avail,
		},
		"home":      cfg.Home,
		"mcpUrl":    mcpURL,
		"apiUrl":    apiURL,
		"startedAt": startedAt,
		"csrf":      csrf,
	}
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

func startTunnelAttempt(cfBin string, port int, extraArgs []string, timeout time.Duration) (string, int, error) {
	// Redirect stdout/stderr to a regular file (never a pipe) so cloudflared cannot
	// hit SIGPIPE/EPIPE and exit after "start fik" returns to the shell prompt.
	logFile, err := os.OpenFile(tunnelLogFilePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	args := make([]string, 0, len(extraArgs)+4)
	args = append(args, "tunnel", "--no-autoupdate")
	args = append(args, extraArgs...)
	args = append(args, "--url", fmt.Sprintf("http://127.0.0.1:%d", port))
	cmd := exec.Command(cfBin, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return "", 0, err
	}
	_ = logFile.Close()

	deadline := time.Now().Add(timeout)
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
	time.Sleep(250 * time.Millisecond)
	tail := readLogTail(tunnelLogFilePath, 8)
	return "", 0, fmt.Errorf("timed out waiting for Cloudflare tunnel URL; check ~/.fik/tunnel.log\n%s", tail)
}

func startTunnel(cfBin string, port int) (string, int, error) {
	url, pid, err := startTunnelAttempt(cfBin, port, nil, 30*time.Second)
	if err == nil {
		return url, pid, nil
	}
	fmt.Println("[fik] Tunnel timed out or failed on default protocol; retrying with --protocol http2...")
	url, pid, err2 := startTunnelAttempt(cfBin, port, []string{"--protocol", "http2"}, 45*time.Second)
	if err2 == nil {
		return url, pid, nil
	}
	firstLine := strings.SplitN(err.Error(), "\n", 2)[0]
	return "", 0, fmt.Errorf("%s\n(First attempt: %s)", err2.Error(), firstLine)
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
	Status     string `json:"status"`
	PID        int    `json:"pid,omitempty"`
	Method     string `json:"method,omitempty"`
	UIPassword string `json:"uiPassword,omitempty"`
	Error      string `json:"error,omitempty"`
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
	childArgs := []string{exe, "start", "--bg-child", "--port", strconv.Itoa(f.Port), "--home", f.Home, "--max-lifetime", strconv.Itoa(f.MaxLifetimeMin)}
	if f.ReadOnly {
		childArgs = append(childArgs, "--read-only")
	} else if f.AllowWrite {
		childArgs = append(childArgs, "--allow-write")
	}
	if f.NoShell {
		childArgs = append(childArgs, "--no-shell")
	}
	if f.NoSudo {
		childArgs = append(childArgs, "--no-sudo")
	} else if f.AllowSudo {
		childArgs = append(childArgs, "--allow-sudo")
	}
	if f.NoRoot {
		childArgs = append(childArgs, "--no-root")
	} else if f.AllowRoot {
		childArgs = append(childArgs, "--allow-root")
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
			display := *st
			if bgNow := readBgStatus(); bgNow != nil && bgNow.UIPassword != "" {
				display.UIPassword = bgNow.UIPassword
				bgNow.UIPassword = ""
				writeBgStatus(*bgNow)
			}
			printBanner(display)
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
	uiURL := st.UIURL
	if uiURL == "" {
		uiURL = st.TunnelURL + "/"
	}
	fmt.Printf("Web UI:   %s  (if NXDOMAIN: use 1.1.1.1 DNS or wait ~60s)\n", uiURL)
	if st.UIPassword != "" {
		fmt.Printf("Password: %s  (expires in 5m; forced change on first login, min %d chars)\n", st.UIPassword, uiMinPasswordLen)
	}
	fmt.Printf("MCP URL:  %s\n", st.MCPURL)
	fmt.Printf("API URL:  %s\n", st.APIURL)
	fmt.Printf("API Key:  %s\n", st.APIKey)
	fmt.Printf("Header:   Authorization: Bearer %s\n", st.APIKey)
	fmt.Printf("Mode:     %s  |  Root: %s\n", st.Mode, st.Home)
	if isRunningAsRoot() && st.Permissions != nil && st.Permissions.NoRoot && !st.Permissions.ReadOnly {
		if drop, err := resolveUnprivilegedIDs(); err == nil && !isDirWritableByIDs(st.Home, drop.UID, drop.GID) {
			fmt.Printf("Warning:  Host root %s is not writable by %s (fs_write/fs_patch/fs_delete will fail with EACCES). Pass --home <writable-dir> or use --read-only.\n", st.Home, drop.User)
		}
	}
	if st.ExpiresAt != "" {
		fmt.Printf("Expires:  %s\n", st.ExpiresAt)
	}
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

func appendAuditLog(status int, durationMs int64, method, pathname, detail, ip, meta string) {
	_ = ensureDirs()
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	suffix := ""
	if meta != "" {
		suffix = " " + meta
	}
	line := fmt.Sprintf("%s %d %dms %s %s %s %s%s\n",
		ts,
		status,
		durationMs,
		sanitizeLogToken(method, 12),
		sanitizeLogToken(pathname, 120),
		sanitizeLogToken(detail, 80),
		sanitizeLogToken(ip, 64),
		suffix,
	)
	fh, err := os.OpenFile(auditLogFilePath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer fh.Close()
	_, _ = fh.WriteString(line)
}

func (rt *runtimeState) clearAuditLogs() {
	rt.mu.Lock()
	rt.activity = nil
	rt.mu.Unlock()
	_ = ensureDirs()
	fh, err := os.OpenFile(auditLogFilePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		_ = fh.Close()
	}
}

func parseArgs(argv []string) (string, flags, error) {
	home, _ := os.UserHomeDir()
	cmd := "start"
	f := flags{Home: home, LogTarget: "audit", LogLines: 50, MaxLifetimeMin: defaultMaxLifetimeMin}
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
		case "--allow-write":
			f.AllowWrite = true
		case "--no-shell":
			f.NoShell = true
		case "--no-sudo":
			f.NoSudo = true
		case "--allow-sudo":
			f.AllowSudo = true
		case "--no-root":
			f.NoRoot = true
		case "--allow-root":
			f.AllowRoot = true
		case "--max-lifetime":
			if i+1 >= len(argv) {
				return "", f, errors.New("missing value for --max-lifetime")
			}
			i++
			mins, err := strconv.Atoi(argv[i])
			if err != nil || mins < 1 || mins > maxLifetimeLimitMin {
				return "", f, fmt.Errorf("invalid --max-lifetime value (use 1-%d minutes)", maxLifetimeLimitMin)
			}
			f.MaxLifetimeMin = mins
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
			f.ExplicitHome = true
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
	// Fail-closed defaults: noSudo and noRoot default on; readOnly defaults on when root.
	explicitReadOnly := f.ReadOnly
	explicitNoSudo := f.NoSudo
	explicitNoRoot := f.NoRoot
	if explicitReadOnly {
		f.ReadOnly = true
	} else if f.AllowWrite {
		f.ReadOnly = false
	} else {
		f.ReadOnly = isRunningAsRoot()
	}
	if explicitNoSudo {
		f.NoSudo = true
	} else if f.AllowSudo {
		f.NoSudo = false
	} else {
		f.NoSudo = true
	}
	if explicitNoRoot {
		f.NoRoot = true
	} else if f.AllowRoot {
		f.NoRoot = false
	} else {
		f.NoRoot = true
	}
	if !f.ExplicitHome && (cmd == "start" || cmd == "restart" || cmd == "serve") {
		f.Home = resolveDefaultHostRoot(f.NoRoot, f.ReadOnly)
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
	uiPassword := os.Getenv("FIK_UI_PASSWORD")
	if uiPassword == "" {
		uiPassword = generateUIPassword()
	}
	salt := randomHex(16)
	maxLifetime := parseMaxLifetime(f)
	sessionExpiresAt := time.Now().Add(maxLifetime)
	startupCodeExpiresAt := time.Now().Add(parseStartupCodeTTL())
	rt := &runtimeState{
		cfg:                  config{APIKey: apiKey, ReadOnly: f.ReadOnly, NoShell: f.NoShell, NoSudo: f.NoSudo, NoRoot: f.NoRoot, Home: f.Home},
		uiSalt:               salt,
		uiPassHash:           hashUIPassword(salt, uiPassword),
		startupCodeExpiresAt: startupCodeExpiresAt,
		uiSessions:           map[string]uiSession{},
		sessionExpiresAt:     sessionExpiresAt,
		activity:             []activityEntry{},
		kaMode:               "off",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		started := time.Now()
		pathname := r.URL.Path
		ip := clientIP(r)
		detail := "-"
		cmdSummary := ""
		blockedErr := ""
		w := &statusRecorder{ResponseWriter: rw, status: 200}
		defer func() {
			if (pathname == "/health" && r.Method == http.MethodGet) || pathname == "/" || pathname == "/ui" || strings.HasPrefix(pathname, "/ui/api/") {
				return
			}
			nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
			durMs := time.Since(started).Milliseconds()
			logDetail := detail
			if cmdSummary != "" {
				logDetail = detail + " " + cmdSummary
			}
			rt.mu.Lock()
			cfgSnap := rt.cfg
			rt.mu.Unlock()
			modeLabel := currentModeLabel(cfgSnap)
			effUser := getEffectiveUser(cfgSnap)
			metaStr := fmt.Sprintf("mode=%s root=%s user=%s",
				sanitizeLogToken(whitespaceRe.ReplaceAllString(modeLabel, ""), 40),
				sanitizeLogToken(cfgSnap.Home, 80),
				sanitizeLogToken(effUser, 32),
			)
			appendAuditLog(w.status, durMs, r.Method, pathname, logDetail, ip, metaStr)
			action := detail
			if action == "-" {
				action = r.Method + " " + pathname
			}
			command := cmdSummary
			if command == "" {
				command = pathname
			}
			rt.recordActivity(activityEntry{
				Time:          nowISO,
				Status:        w.status,
				DurationMs:    durMs,
				Method:        r.Method,
				Path:          pathname,
				Action:        action,
				Command:       command,
				Blocked:       blockedErr != "",
				Error:         blockedErr,
				IP:            ip,
				Mode:          modeLabel,
				ReadOnly:      cfgSnap.ReadOnly,
				NoRoot:        cfgSnap.NoRoot,
				HostRoot:      cfgSnap.Home,
				EffectiveUser: effUser,
			})
		}()

		if !rt.sessionExpiresAt.IsZero() && !time.Now().Before(rt.sessionExpiresAt) {
			sendJSON(w, 410, map[string]any{"error": "Session expired (maximum lifetime reached). Run start fik for a new session."})
			return
		}
		if pathname == "/health" && r.Method == http.MethodGet {
			sendJSON(w, 200, map[string]any{"ok": true, "service": "fik"})
			return
		}
		if (pathname == "/" || pathname == "/ui") && r.Method == http.MethodGet {
			sendHTML(w, 200, renderWebUIHTML())
			return
		}
		if strings.HasPrefix(pathname, "/ui/api/") {
			cfgNowForUI := rt.snapshotConfig()
			if verifyBearer(r, cfgNowForUI.APIKey) {
				sendJSON(w, 403, map[string]any{"error": "Agent API key cannot access Web UI controls or change password."})
				return
			}
			if pathname == "/ui/api/login" && r.Method == http.MethodPost {
				rt.mu.Lock()
				retryAfter := rt.checkGlobalLockoutLocked()
				if retryAfter > 0 {
					rt.mu.Unlock()
					w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
					sendJSON(w, 429, map[string]any{"error": fmt.Sprintf("Too many failed attempts. Locked for %d seconds.", retryAfter)})
					return
				}
				rt.mu.Unlock()
				body, bErr := readJSONBody(r)
				if bErr != nil {
					sendJSON(w, 400, map[string]any{"error": bErr.Error()})
					return
				}
				pw, _ := body["password"].(string)
				rt.mu.Lock()
				if !rt.passwordChanged && !rt.startupCodeExpiresAt.IsZero() && time.Now().After(rt.startupCodeExpiresAt) {
					rt.mu.Unlock()
					sendJSON(w, 401, map[string]any{"error": "Startup password expired. Run start fik again to generate a new code."})
					return
				}
				if !rt.verifyUIPasswordLocked(pw) {
					lockSec := rt.recordGlobalAuthFailureLocked()
					rt.mu.Unlock()
					if lockSec > 0 {
						w.Header().Set("Retry-After", strconv.Itoa(lockSec))
						sendJSON(w, 429, map[string]any{"error": fmt.Sprintf("Too many failed attempts. Locked for %d seconds.", lockSec)})
						return
					}
					sendJSON(w, 401, map[string]any{"error": "Invalid password."})
					return
				}
				rt.resetGlobalAuthFailuresLocked()
				token := randomHex(32)
				csrf := randomHex(24)
				pwChanged := rt.passwordChanged
				mustChange := !pwChanged
				rt.uiSessions[token] = uiSession{CSRF: csrf, ExpiresAt: time.Now().Add(uiSessionTTL), MustChangePassword: mustChange}
				rt.mu.Unlock()
				cookie := fmt.Sprintf("fik_ui=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400", token)
				if isHTTPSRequest(r) {
					cookie += "; Secure"
				}
				w.Header().Set("Set-Cookie", cookie)
				sendJSON(w, 200, map[string]any{"ok": true, "csrf": csrf, "passwordChanged": pwChanged, "mustChangePassword": mustChange})
				return
			}

			sessToken, sess, ok := rt.getUISession(r)
			if !ok {
				sendJSON(w, 401, map[string]any{"error": "Authentication required."})
				return
			}
			if r.Method == http.MethodPost {
				if !secureEqual(r.Header.Get("X-FIK-CSRF"), sess.CSRF) {
					sendJSON(w, 403, map[string]any{"error": "Invalid CSRF token."})
					return
				}
			}
			if sess.MustChangePassword && pathname != "/ui/api/state" && pathname != "/ui/api/password" && pathname != "/ui/api/logout" {
				sendJSON(w, 403, map[string]any{"error": "Password change required before accessing controls or logs."})
				return
			}
			switch {
			case pathname == "/ui/api/logout" && r.Method == http.MethodPost:
				rt.mu.Lock()
				delete(rt.uiSessions, sessToken)
				rt.mu.Unlock()
				cookie := "fik_ui=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
				if isHTTPSRequest(r) {
					cookie += "; Secure"
				}
				w.Header().Set("Set-Cookie", cookie)
				sendJSON(w, 200, map[string]any{"ok": true})
			case pathname == "/ui/api/state" && r.Method == http.MethodGet:
				sendJSON(w, 200, rt.buildUIStatePayload(sess.CSRF, sess.MustChangePassword))
			case pathname == "/ui/api/logs" && r.Method == http.MethodGet:
				limit := 100
				if raw := r.URL.Query().Get("limit"); raw != "" {
					if n, err := strconv.Atoi(raw); err == nil {
						limit = n
					}
				}
				if limit < 1 {
					limit = 1
				}
				if limit > maxActivityLogs {
					limit = maxActivityLogs
				}
				rt.mu.Lock()
				if limit > len(rt.activity) {
					limit = len(rt.activity)
				}
				entries := make([]activityEntry, limit)
				copy(entries, rt.activity[:limit])
				rt.mu.Unlock()
				sendJSON(w, 200, map[string]any{"ok": true, "entries": entries})
			case pathname == "/ui/api/logs/clear" && r.Method == http.MethodPost:
				rt.clearAuditLogs()
				sendJSON(w, 200, map[string]any{"ok": true, "cleared": true})
			case pathname == "/ui/api/stop" && r.Method == http.MethodPost:
				sendJSON(w, 200, map[string]any{"ok": true, "stopping": true})
				rt.mu.Lock()
				stopper := rt.onShutdown
				rt.mu.Unlock()
				if stopper != nil {
					time.AfterFunc(150*time.Millisecond, func() { stopper("stopped-via-web-ui") })
				}
			case pathname == "/ui/api/permissions" && r.Method == http.MethodPost:
				body, bErr := readJSONBody(r)
				if bErr != nil {
					sendJSON(w, 400, map[string]any{"error": bErr.Error()})
					return
				}
				rt.mu.Lock()
				if v, ok := body["readOnly"].(bool); ok {
					rt.cfg.ReadOnly = v
				}
				if v, ok := body["noShell"].(bool); ok {
					rt.cfg.NoShell = v
				}
				if v, ok := body["noSudo"].(bool); ok {
					rt.cfg.NoSudo = v
				}
				if v, ok := body["noRoot"].(bool); ok {
					rt.cfg.NoRoot = v
				}
				cfgNow := rt.cfg
				rt.mu.Unlock()
				if st := readState(); st != nil {
					st.Mode = currentModeLabel(cfgNow)
					st.Permissions = &permissionsState{
						ReadOnly: cfgNow.ReadOnly,
						NoShell:  cfgNow.NoShell,
						NoSudo:   cfgNow.NoSudo,
						NoRoot:   cfgNow.NoRoot,
					}
					_ = writeState(*st)
				}
				sendJSON(w, 200, rt.buildUIStatePayload(sess.CSRF, sess.MustChangePassword))
			case pathname == "/ui/api/password" && r.Method == http.MethodPost:
				rt.mu.Lock()
				retryAfter := rt.checkGlobalLockoutLocked()
				if retryAfter > 0 {
					rt.mu.Unlock()
					w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
					sendJSON(w, 429, map[string]any{"error": fmt.Sprintf("Too many failed attempts. Locked for %d seconds.", retryAfter)})
					return
				}
				rt.mu.Unlock()
				body, bErr := readJSONBody(r)
				if bErr != nil {
					sendJSON(w, 400, map[string]any{"error": bErr.Error()})
					return
				}
				rawCurr, hasCurr := body["currentPassword"]
				currPw, currIsStr := rawCurr.(string)
				nextPw, _ := body["newPassword"].(string)
				rawAdminName, hasAdminName := body["adminName"]
				adminNameIn, adminNameIsStr := rawAdminName.(string)
				rt.mu.Lock()
				canSkipCurrent := sess.MustChangePassword && !rt.passwordChanged && (!hasCurr || rawCurr == nil)
				if !canSkipCurrent {
					if !currIsStr || !rt.verifyUIPasswordLocked(currPw) {
						lockSec := rt.recordGlobalAuthFailureLocked()
						rt.mu.Unlock()
						if lockSec > 0 {
							w.Header().Set("Retry-After", strconv.Itoa(lockSec))
							sendJSON(w, 429, map[string]any{"error": fmt.Sprintf("Too many failed attempts. Locked for %d seconds.", lockSec)})
							return
						}
						sendJSON(w, 401, map[string]any{"error": "Current password is incorrect."})
						return
					}
				}
				if len(nextPw) < uiMinPasswordLen || len(nextPw) > 128 {
					rt.mu.Unlock()
					sendJSON(w, 400, map[string]any{"error": fmt.Sprintf("New password must be %d-128 characters.", uiMinPasswordLen)})
					return
				}
				nextAdminName := rt.adminName
				if nextAdminName == "" {
					nextAdminName = "admin"
				}
				if hasAdminName && adminNameIsStr {
					cleaned := strings.TrimSpace(ctrlCharRe.ReplaceAllString(adminNameIn, ""))
					if len([]rune(cleaned)) > 48 {
						cleaned = string([]rune(cleaned)[:48])
					}
					if cleaned == "" {
						rt.mu.Unlock()
						sendJSON(w, 400, map[string]any{"error": "Display name cannot be empty."})
						return
					}
					nextAdminName = cleaned
				}
				rt.resetGlobalAuthFailuresLocked()
				newSalt := randomHex(16)
				rt.uiSalt = newSalt
				rt.uiPassHash = hashUIPassword(newSalt, nextPw)
				rt.passwordChanged = true
				rt.adminName = nextAdminName
				rt.startupCodeExpiresAt = time.Time{}
				newCSRF := randomHex(24)
				rt.uiSessions = map[string]uiSession{
					sessToken: {CSRF: newCSRF, ExpiresAt: time.Now().Add(uiSessionTTL), MustChangePassword: false},
				}
				rt.mu.Unlock()
				if st := readState(); st != nil {
					st.UIPasswordChanged = true
					_ = writeState(*st)
				}
				sendJSON(w, 200, map[string]any{"ok": true, "csrf": newCSRF, "mustChangePassword": false, "adminName": nextAdminName})
			case pathname == "/ui/api/keepalive" && r.Method == http.MethodPost:
				body, bErr := readJSONBody(r)
				if bErr != nil {
					sendJSON(w, 400, map[string]any{"error": bErr.Error()})
					return
				}
				mode, _ := body["mode"].(string)
				if mode == "" {
					mode = "off"
				}
				rt.mu.Lock()
				p := rt.port
				rt.mu.Unlock()
				if err := rt.applyKeepaliveMode(p, mode); err != nil {
					sendJSON(w, 400, map[string]any{"error": err.Error()})
					return
				}
				sendJSON(w, 200, rt.buildUIStatePayload(sess.CSRF, sess.MustChangePassword))
			default:
				sendJSON(w, 404, map[string]any{"error": "Not found."})
			}
			return
		}

		cfg := rt.snapshotConfig()
		if !verifyBearer(r, cfg.APIKey) {
			sendJSON(w, 401, map[string]any{"error": "Unauthorized. Provide Authorization: Bearer <api_key>."})
			return
		}
		if pathname == "/mcp" {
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
		case pathname == "/mcp" && r.Method == http.MethodGet:
			names := []string{}
			for _, t := range toolDefinitions(cfg) {
				if n, ok := t["name"].(string); ok {
					names = append(names, n)
				}
			}
			sendJSON(w, 200, map[string]any{"name": "fik-host", "version": version, "transport": "streamable-http", "protocolVersions": supportedMCPVersions, "tools": names})
			return
		case pathname == "/mcp" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				blockedErr = bErr.Error()
				sendJSON(w, 400, map[string]any{"error": blockedErr})
				return
			}
			if m, ok := body["method"].(string); ok {
				if m == "tools/call" {
					if params, ok := body["params"].(map[string]any); ok {
						if name, ok := params["name"].(string); ok && name != "" {
							detail = "tools/call:" + name
							subArgs, _ := params["arguments"].(map[string]any)
							cmdSummary = summarizeCommandDetail(name, subArgs)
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
			if resMap, ok := reply["result"].(map[string]any); ok {
				if isErr, ok := resMap["isError"].(bool); ok && isErr {
					if content, ok := resMap["content"].([]map[string]any); ok && len(content) > 0 {
						if txt, ok := content[0]["text"].(string); ok {
							if len(txt) > 140 {
								txt = txt[:140]
							}
							blockedErr = txt
						}
					}
				}
			}
			sendJSON(w, 200, reply)
			return
		case pathname == "/api/v1/host/info" && r.Method == http.MethodGet:
			out = runHostInfo(cfg)
		case pathname == "/api/v1/logs/tail" && r.Method == http.MethodGet:
			ln, _ := strconv.Atoi(r.URL.Query().Get("lines"))
			p := r.URL.Query().Get("path")
			if p == "" {
				p = "tunnel"
			}
			cmdSummary = summarizeCommandDetail(pathname, map[string]any{"path": p})
			out, err = runLogTail(cfg, p, ln)
		case pathname == "/api/v1/proc/list" && r.Method == http.MethodGet:
			out = runProcList(cfg)
		case pathname == "/api/v1/cron/list" && r.Method == http.MethodGet:
			out, err = runCronList(cfg)
		case pathname == "/api/v1/fs/list" && r.Method == http.MethodGet:
			p := r.URL.Query().Get("path")
			if p == "" {
				p = "."
			}
			cmdSummary = summarizeCommandDetail(pathname, map[string]any{"path": p})
			out, err = runFsList(cfg, p)
		case pathname == "/api/v1/fs/search" && r.Method == http.MethodGet:
			cv := strings.ToLower(r.URL.Query().Get("content"))
			mr, _ := strconv.Atoi(r.URL.Query().Get("maxResults"))
			q := r.URL.Query().Get("query")
			p := r.URL.Query().Get("path")
			if p == "" {
				p = "."
			}
			cmdSummary = summarizeCommandDetail(pathname, map[string]any{"query": q, "path": p})
			out, err = runFsSearch(cfg, q, p, cv == "true" || cv == "1", mr)
		case pathname == "/api/v1/fs/read" && r.Method == http.MethodGet:
			p := r.URL.Query().Get("path")
			cmdSummary = summarizeCommandDetail(pathname, map[string]any{"path": p})
			out, err = runFsRead(cfg, p)
		case pathname == "/api/v1/fs/write" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				cmdSummary = summarizeCommandDetail(pathname, body)
				p, _ := body["path"].(string)
				c, _ := body["content"].(string)
				out, err = runFsWrite(cfg, p, c)
			}
		case pathname == "/api/v1/fs/patch" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				cmdSummary = summarizeCommandDetail(pathname, body)
				p, _ := body["path"].(string)
				s, _ := body["search"].(string)
				rep, _ := body["replace"].(string)
				all, _ := body["replaceAll"].(bool)
				out, err = runFsPatch(cfg, p, s, rep, all)
			}
		case pathname == "/api/v1/fs/delete" && r.Method == http.MethodDelete:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				p, _ := body["path"].(string)
				if p == "" {
					p = r.URL.Query().Get("path")
				}
				cmdSummary = summarizeCommandDetail(pathname, map[string]any{"path": p})
				rec, _ := body["recursive"].(bool)
				out, err = runFsDelete(cfg, p, rec)
			}
		case pathname == "/api/v1/cpanel/uapi" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				cmdSummary = summarizeCommandDetail(pathname, body)
				m, _ := body["module"].(string)
				fn, _ := body["func"].(string)
				sub, _ := body["args"].(map[string]any)
				out, err = runCpanelUapi(cfg, m, fn, sub)
			}
		case pathname == "/api/v1/shell/exec" && r.Method == http.MethodPost:
			body, bErr := readJSONBody(r)
			if bErr != nil {
				err = bErr
			} else {
				cmdSummary = summarizeCommandDetail(pathname, body)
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
			blockedErr = err.Error()
			sendJSON(w, 400, map[string]any{"error": blockedErr})
			return
		}
		sendJSON(w, 200, out)
	})

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", f.Port))
	if err != nil {
		return err
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	rt.mu.Lock()
	rt.port = actualPort
	rt.onShutdown = func(reason string) {
		rt.stopKeepaliveWorker()
		if reason != "" {
			appendAuditLog(410, 0, "SYS", "/", reason, "127.0.0.1", "")
		}
		if st := readState(); st != nil && st.ServerPID == os.Getpid() && st.TunnelPID > 0 {
			killPID(st.TunnelPID)
		}
		_ = ln.Close()
		os.Exit(0)
	}
	rt.mu.Unlock()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		rt.stopKeepaliveWorker()
		_ = ln.Close()
		os.Exit(0)
	}()
	go func() {
		wait := time.Until(sessionExpiresAt)
		if wait > 0 {
			timer := time.NewTimer(wait)
			<-timer.C
		}
		rt.onShutdown("max-session-lifetime-expired")
	}()
	ready, _ := json.Marshal(map[string]any{"ready": true, "port": actualPort, "pid": os.Getpid(), "keyHash": sha256Hex(apiKey), "expiresAt": sessionExpiresAt.UTC().Format(time.RFC3339)})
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
	uiPassword := generateUIPassword()
	expectedKeyHash := sha256Hex(apiKey)
	mode := currentModeLabel(config{ReadOnly: f.ReadOnly, NoShell: f.NoShell, NoSudo: f.NoSudo, NoRoot: f.NoRoot, Home: f.Home})
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	maxLifetime := parseMaxLifetime(f)
	sessionExpiresAt := time.Now().Add(maxLifetime)
	args := []string{"serve", "--port", strconv.Itoa(f.Port), "--home", f.Home, "--max-lifetime", strconv.Itoa(f.MaxLifetimeMin)}
	if f.ReadOnly {
		args = append(args, "--read-only")
	} else if f.AllowWrite {
		args = append(args, "--allow-write")
	}
	if f.NoShell {
		args = append(args, "--no-shell")
	}
	if f.NoSudo {
		args = append(args, "--no-sudo")
	} else if f.AllowSudo {
		args = append(args, "--allow-sudo")
	}
	if f.NoRoot {
		args = append(args, "--no-root")
	} else if f.AllowRoot {
		args = append(args, "--allow-root")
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
	cmd.Env = append(os.Environ(), "FIK_API_KEY="+apiKey, "FIK_UI_PASSWORD="+uiPassword)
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
		Version:           version,
		Runtime:           "go",
		ServerPID:         info.PID,
		TunnelPID:         tunnelPID,
		WorkerPID:         workerPID,
		KeepaliveMode:     "off",
		BackgroundMode:    bgMethod,
		SessionName:       sessName,
		PublicHealth:      publicHealth,
		Port:              info.Port,
		Home:              f.Home,
		Mode:              mode,
		TunnelURL:         tunnelURL,
		UIURL:             tunnelURL + "/",
		UIPasswordChanged: false,
		Permissions: &permissionsState{
			ReadOnly: f.ReadOnly,
			NoShell:  f.NoShell,
			NoSudo:   f.NoSudo,
			NoRoot:   f.NoRoot,
		},
		MCPURL:    tunnelURL + "/mcp",
		APIURL:    tunnelURL + "/api/v1",
		APIKey:    apiKey,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		ExpiresAt: sessionExpiresAt.UTC().Format(time.RFC3339),
	}
	if err := writeState(st); err != nil {
		killPID(tunnelPID)
		killPID(info.PID)
		return err
	}
	if f.BgChild {
		writeBgStatus(bgStatus{Status: "running", PID: os.Getpid(), Method: bgMethod, UIPassword: uiPassword})
		runKeepaliveLoop(info.Port, sessionExpiresAt, true)
		return nil
	}
	display := st
	display.UIPassword = uiPassword
	printBanner(display)
	if f.Keepalive {
		fmt.Printf("[fik] Keepalive active (silent ping every 60s, stops at %s). Press Ctrl+C to return to shell; fik stays running.\n", st.ExpiresAt)
		runKeepaliveLoop(info.Port, sessionExpiresAt, false)
	}
	return nil
}

func runKeepaliveLoop(port int, expiresAt time.Time, silent bool) {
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
		if !expiresAt.IsZero() && !time.Now().Before(expiresAt) {
			return
		}
		select {
		case <-sigCh:
			return
		case <-ticker.C:
			if !expiresAt.IsZero() && !time.Now().Before(expiresAt) {
				return
			}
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
		`  curl -4 -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp" || curl -fsSL --show-error --connect-timeout 10 --max-time 60 "$1" -o "$tmp"`,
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
	if len(os.Args) > 1 && os.Args[1] == "__fs-worker" {
		if err := runFsWorker(); err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(fsWorkerResponse{OK: false, Error: err.Error()})
			os.Exit(1)
		}
		return
	}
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
  --no-sudo               Blocks sudo, su, doas, pkexec, and visudo (default: on).
  --allow-sudo            Explicitly allow sudo-class commands in shell_exec.
  --no-root               Drop OS privileges to nobody when running as root and
                          block root paths/commands (default: on).
  --allow-root            Explicitly allow running tools as root when started as root.
  --read-only             Inspect-only mode (default: on when running as root).
  --allow-write           Explicitly allow writes, deletes, cPanel changes, and shell
                          when running as root.
  --max-lifetime <min>    Hard session lifetime cap in minutes, 1-1440 (default: 240).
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
		uiURL := st.UIURL
		if uiURL == "" {
			uiURL = st.TunnelURL + "/"
		}
		fmt.Printf("      Web UI:  %s\n", uiURL)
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
		if st.ExpiresAt != "" {
			fmt.Printf("      Expires: %s\n", st.ExpiresAt)
		}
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
