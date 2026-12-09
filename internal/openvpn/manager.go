package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultRestartBackoff = 2 * time.Second
	maxRestartBackoff     = 30 * time.Second
	shutdownGracePeriod   = 5 * time.Second
)

// Options configures the OpenVPN subprocess supervisor and management server.
type Options struct {
	Binary         string
	ConfigPath     string
	AuthFile       string
	Username       string
	Password       string
	ExtraArgs      []string
	RestartBackoff time.Duration
	Logger         *slog.Logger
}

// Manager supervises the external openvpn process and exposes live tunnel status.
type Manager struct {
	opts Options

	mu       sync.RWMutex
	status   Status
	notifyCh chan struct{}
	mgmtConn net.Conn
}

// NewManager creates a Manager initialized in DISCONNECTED state.
func NewManager(opts Options) *Manager {
	if opts.Binary == "" {
		opts.Binary = "openvpn"
	}
	if opts.RestartBackoff <= 0 {
		opts.RestartBackoff = defaultRestartBackoff
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Manager{
		opts: opts,
		status: Status{
			State:     "DISCONNECTED",
			UpdatedAt: time.Now().UTC(),
		},
		notifyCh: make(chan struct{}),
	}
}

// Status returns a snapshot of the current OpenVPN status.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status.Clone()
}

// WaitConnected blocks until the tunnel reaches CONNECTED or ctx is canceled.
func (m *Manager) WaitConnected(ctx context.Context) error {
	for {
		m.mu.RLock()
		connected := m.status.IsConnected()
		ch := m.notifyCh
		m.mu.RUnlock()

		if connected {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// Start launches the local management listener and supervises the OpenVPN process
// until ctx is canceled.
func (m *Manager) Start(ctx context.Context) error {
	if strings.TrimSpace(m.opts.ConfigPath) == "" {
		return errors.New("openvpn config path is required")
	}
	if _, err := exec.LookPath(m.opts.Binary); err != nil {
		return fmt.Errorf("locate openvpn binary %q: %w", m.opts.Binary, err)
	}

	authPath := m.opts.AuthFile
	if authPath == "" && (m.opts.Username != "" || m.opts.Password != "") {
		f, err := os.CreateTemp("", "ovpn-auth-*")
		if err != nil {
			return fmt.Errorf("create temp auth file: %w", err)
		}
		tmpPath := f.Name()
		defer os.Remove(tmpPath)

		if err := os.Chmod(tmpPath, 0o600); err != nil {
			_ = f.Close()
			return fmt.Errorf("chmod temp auth file: %w", err)
		}
		if _, err := fmt.Fprintf(f, "%s\n%s\n", m.opts.Username, m.opts.Password); err != nil {
			_ = f.Close()
			return fmt.Errorf("write temp auth file: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close temp auth file: %w", err)
		}
		authPath = tmpPath
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen management tcp: %w", err)
	}
	defer ln.Close()

	mgmtPort := ln.Addr().(*net.TCPAddr).Port
	m.opts.Logger.Info("openvpn management listener started", "addr", ln.Addr().String())

	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		m.acceptLoop(ctx, ln)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	backoff := m.opts.RestartBackoff
	for {
		if ctx.Err() != nil {
			m.closeMgmtConn()
			acceptWG.Wait()
			return nil
		}

		startTime := time.Now()
		err := m.runOnce(ctx, mgmtPort, authPath)
		m.markDisconnected()

		if ctx.Err() != nil {
			m.closeMgmtConn()
			acceptWG.Wait()
			return nil
		}

		// Reset backoff if the process stayed up long enough to look healthy.
		if time.Since(startTime) > maxRestartBackoff {
			backoff = m.opts.RestartBackoff
		}

		m.opts.Logger.Warn("openvpn exited unexpectedly, scheduling restart", "error", err, "backoff", backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			m.closeMgmtConn()
			acceptWG.Wait()
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxRestartBackoff {
			backoff = maxRestartBackoff
		}
	}
}

func (m *Manager) runOnce(ctx context.Context, mgmtPort int, authPath string) error {
	args := []string{
		"--config", m.opts.ConfigPath,
		"--management", "127.0.0.1", strconv.Itoa(mgmtPort),
		"--management-client",
	}
	if authPath != "" {
		args = append(args, "--auth-user-pass", authPath)
	}
	if len(m.opts.ExtraArgs) > 0 {
		args = append(args, m.opts.ExtraArgs...)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create log pipe: %w", err)
	}

	cmd := exec.Command(m.opts.Binary, args...)
	// Run openvpn from the config directory so relative paths inside the
	// .ovpn file (ca/cert/key/tls-auth) resolve correctly.
	cmd.Dir = filepath.Dir(m.opts.ConfigPath)
	cmd.Stdout = pw
	cmd.Stderr = pw

	m.opts.Logger.Info("starting openvpn", "binary", m.opts.Binary, "config", m.opts.ConfigPath)
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return fmt.Errorf("start openvpn: %w", err)
	}
	// Close write end in parent so reader receives EOF when child exits.
	_ = pw.Close()

	var logWG sync.WaitGroup
	logWG.Add(1)
	go func() {
		defer logWG.Done()
		defer pr.Close()
		m.scanLogs(pr)
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-ctx.Done():
		m.signalStop(cmd)
		timer := time.NewTimer(shutdownGracePeriod)
		select {
		case waitErr = <-waitCh:
			timer.Stop()
		case <-timer.C:
			m.opts.Logger.Warn("openvpn did not stop gracefully, killing process", "pid", cmd.Process.Pid)
			_ = cmd.Process.Kill()
			waitErr = <-waitCh
		}
	}

	logWG.Wait()
	return waitErr
}

func (m *Manager) signalStop(cmd *exec.Cmd) {
	m.mu.RLock()
	conn := m.mgmtConn
	m.mu.RUnlock()

	if conn != nil {
		_, _ = conn.Write([]byte("signal SIGTERM\n"))
	}
	if cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
}

func (m *Manager) scanLogs(r *os.File) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		// Surface openvpn errors at WARN so they are visible at the default
		// log level; everything else stays at DEBUG.
		if isOpenVPNError(line) {
			m.opts.Logger.Warn("openvpn", "line", line)
		} else {
			m.opts.Logger.Debug("openvpn output", "line", line)
		}
		if dns := ParsePushedDNS(line); len(dns) > 0 {
			m.addPushedDNS(dns)
		}
	}
}

var openVPNErrorPatterns = []string{
	"Options error",
	"ERROR:",
	"AUTH_FAILED",
	"TLS Error",
	"Cannot load",
	"cannot stat file",
	"FATAL",
}

func isOpenVPNError(line string) bool {
	for _, p := range openVPNErrorPatterns {
		if strings.Contains(line, p) {
			return true
		}
	}
	return false
}

func (m *Manager) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			m.opts.Logger.Warn("management accept error", "error", err)
			continue
		}
		go m.handleMgmtConn(ctx, conn)
	}
}

func (m *Manager) handleMgmtConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	m.setMgmtConn(conn)
	defer m.clearMgmtConn(conn)

	m.opts.Logger.Debug("openvpn management client connected", "remote", conn.RemoteAddr().String())
	if _, err := conn.Write([]byte("state on\nstate\n")); err != nil {
		m.opts.Logger.Warn("failed to initialize management stream", "error", err)
		return
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			return
		}
		line := scanner.Text()
		if st, ok := ParseStateLine(line); ok {
			m.updateState(st)
		} else if dns := ParsePushedDNS(line); len(dns) > 0 {
			m.addPushedDNS(dns)
		}
	}
	if err := scanner.Err(); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		m.opts.Logger.Debug("management connection closed with error", "error", err)
	}
}

func (m *Manager) setMgmtConn(conn net.Conn) {
	m.mu.Lock()
	prev := m.mgmtConn
	m.mgmtConn = conn
	m.mu.Unlock()
	if prev != nil && prev != conn {
		_ = prev.Close()
	}
}

func (m *Manager) clearMgmtConn(conn net.Conn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mgmtConn == conn {
		m.mgmtConn = nil
		m.status.State = "DISCONNECTED"
		m.status.Description = ""
		m.status.LocalIP = ""
		m.status.LocalIPv6 = ""
		m.status.Interface = ""
		m.status.PushedDNS = nil
		m.status.UpdatedAt = time.Now().UTC()
		m.broadcastLocked()
	}
}

func (m *Manager) closeMgmtConn() {
	m.mu.Lock()
	conn := m.mgmtConn
	m.mgmtConn = nil
	m.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (m *Manager) updateState(next Status) {
	if next.LocalIP != "" {
		next.Interface = FindInterfaceByIP(next.LocalIP)
	} else if next.LocalIPv6 != "" {
		next.Interface = FindInterfaceByIP(next.LocalIPv6)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Preserve pushed DNS parsed during GET_CONFIG while transitioning through
	// ASSIGN_IP -> ADD_ROUTES -> CONNECTED; reset on disconnect/reconnect/restart.
	switch next.State {
	case "DISCONNECTED", "RECONNECTING", "EXITING":
		next.PushedDNS = nil
	case "CONNECTING":
		if m.status.State == "CONNECTED" {
			next.PushedDNS = nil
		} else {
			next.PushedDNS = append([]string(nil), m.status.PushedDNS...)
		}
	default:
		next.PushedDNS = append([]string(nil), m.status.PushedDNS...)
	}

	prevState := m.status.State
	m.status = next
	m.broadcastLocked()

	if prevState != next.State {
		m.opts.Logger.Info("openvpn state changed",
			"from", prevState,
			"to", next.State,
			"description", next.Description,
			"local_ip", next.LocalIP,
			"interface", next.Interface,
		)
	}
}

func (m *Manager) addPushedDNS(servers []string) {
	if len(servers) == 0 {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	existing := make(map[string]struct{}, len(m.status.PushedDNS))
	for _, s := range m.status.PushedDNS {
		existing[s] = struct{}{}
	}
	changed := false
	for _, s := range servers {
		if _, ok := existing[s]; !ok {
			existing[s] = struct{}{}
			m.status.PushedDNS = append(m.status.PushedDNS, s)
			changed = true
		}
	}
	if changed {
		m.status.UpdatedAt = time.Now().UTC()
		m.broadcastLocked()
		m.opts.Logger.Info("captured pushed DNS from openvpn", "dns", m.status.PushedDNS)
	}
}

func (m *Manager) markDisconnected() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.status.State == "DISCONNECTED" && m.status.LocalIP == "" && len(m.status.PushedDNS) == 0 {
		return
	}
	m.status = Status{
		State:     "DISCONNECTED",
		UpdatedAt: time.Now().UTC(),
	}
	m.broadcastLocked()
}

func (m *Manager) broadcastLocked() {
	close(m.notifyCh)
	m.notifyCh = make(chan struct{})
}
