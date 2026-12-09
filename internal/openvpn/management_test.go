package openvpn

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseStateLine(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		wantOK   bool
		wantStat Status
	}{
		{
			name:   "realtime connected state with ipv6",
			line:   ">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,198.51.100.10,1194,10.0.0.2,54321,fd00::2",
			wantOK: true,
			wantStat: Status{
				State:       "CONNECTED",
				Description: "SUCCESS",
				LocalIP:     "10.8.0.2",
				RemoteIP:    "198.51.100.10",
				RemotePort:  "1194",
				LocalIPv6:   "fd00::2",
			},
		},
		{
			name:   "polled connecting state minimal fields",
			line:   "1700000005,CONNECTING,,,198.51.100.10,1194",
			wantOK: true,
			wantStat: Status{
				State:      "CONNECTING",
				RemoteIP:   "198.51.100.10",
				RemotePort: "1194",
			},
		},
		{
			name:   "two fields only",
			line:   ">STATE:1700000010,WAIT",
			wantOK: true,
			wantStat: Status{
				State: "WAIT",
			},
		},
		{
			name:   "non-state management line",
			line:   "SUCCESS: real-time state notification set to ON",
			wantOK: false,
		},
		{
			name:   "empty line",
			line:   "   ",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseStateLine(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ParseStateLine(%q) ok=%v, want %v", tc.line, ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got.State != tc.wantStat.State ||
				got.Description != tc.wantStat.Description ||
				got.LocalIP != tc.wantStat.LocalIP ||
				got.RemoteIP != tc.wantStat.RemoteIP ||
				got.RemotePort != tc.wantStat.RemotePort ||
				got.LocalIPv6 != tc.wantStat.LocalIPv6 {
				t.Fatalf("got %+v, want %+v", got, tc.wantStat)
			}
		})
	}
}

func TestParsePushedDNS(t *testing.T) {
	tests := []struct {
		name string
		line string
		want []string
	}{
		{
			name: "single ipv4 dns",
			line: "PUSH: Received control message: 'PUSH_REPLY,route 10.8.0.0 255.255.255.0,dhcp-option DNS 10.8.0.1,ping 10'",
			want: []string{"10.8.0.1"},
		},
		{
			name: "multiple ipv4 and ipv6 dns deduplicated",
			line: "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 1.1.1.1,dhcp-option DNS 2606:4700:4700::1111,dhcp-option DNS 1.1.1.1'",
			want: []string{"1.1.1.1", "2606:4700:4700::1111"},
		},
		{
			name: "ignores invalid ip",
			line: "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS not-an-ip,dhcp-option DNS 8.8.8.8'",
			want: []string{"8.8.8.8"},
		},
		{
			name: "unrelated line",
			line: "Initialization Sequence Completed",
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParsePushedDNS(tc.line)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("got[%d]=%q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestManagerLifecycleAndRestart(t *testing.T) {
	tmpDir := t.TempDir()
	wrapperPath := filepath.Join(tmpDir, "fake-openvpn.sh")
	script := fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestHelperOpenVPNProcess$ -- \"$@\"\n", os.Args[0])
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write wrapper script: %v", err)
	}

	ovpnCfg := filepath.Join(tmpDir, "client.ovpn")
	if err := os.WriteFile(ovpnCfg, []byte("client\n"), 0o600); err != nil {
		t.Fatalf("write dummy ovpn: %v", err)
	}

	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("GO_TEST_STATE_DIR", tmpDir)

	mgr := NewManager(Options{
		Binary:         wrapperPath,
		ConfigPath:     ovpnCfg,
		Username:       "vpnuser",
		Password:       "vpnpass",
		RestartBackoff: 50 * time.Millisecond,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.Start(ctx)
	}()

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	if err := mgr.WaitConnected(waitCtx); err != nil {
		t.Fatalf("WaitConnected initial failed: %v", err)
	}

	// Wait briefly for pushed DNS line to be processed alongside CONNECTED state.
	deadline := time.Now().Add(2 * time.Second)
	var st Status
	for {
		st = mgr.Status()
		if st.IsConnected() && len(st.PushedDNS) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected connected status with pushed DNS, got %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if st.LocalIP != "127.0.0.1" {
		t.Fatalf("expected LocalIP=127.0.0.1, got %q", st.LocalIP)
	}
	if st.PushedDNS[0] != "10.8.0.1" {
		t.Fatalf("expected PushedDNS=[10.8.0.1], got %v", st.PushedDNS)
	}
	if st.Interface == "" {
		t.Fatal("expected Interface for 127.0.0.1 loopback to be resolved")
	}

	// Trigger exit of run #1 and verify Kill Switch trips and manager restarts.
	if err := os.WriteFile(filepath.Join(tmpDir, "trigger_exit"), []byte("1"), 0o600); err != nil {
		t.Fatalf("write trigger_exit: %v", err)
	}

	// Wait for run #2 marker to appear and reconnect.
	run2Deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(filepath.Join(tmpDir, "run_count"))
		if err == nil && strings.TrimSpace(string(raw)) == "2" {
			break
		}
		if time.Now().After(run2Deadline) {
			t.Fatalf("expected openvpn restart to run #2, last run_count=%q err=%v", string(raw), err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	waitCtx2, waitCancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel2()
	if err := mgr.WaitConnected(waitCtx2); err != nil {
		t.Fatalf("WaitConnected after restart failed: %v", err)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error on cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Manager.Start did not exit cleanly after context cancel")
	}
}

func TestHelperOpenVPNProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}

	stateDir := os.Getenv("GO_TEST_STATE_DIR")
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}

	var mgmtHost, mgmtPort, authPath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--management":
			if i+2 < len(args) {
				mgmtHost = args[i+1]
				mgmtPort = args[i+2]
				i += 2
			}
		case "--auth-user-pass":
			if i+1 < len(args) {
				authPath = args[i+1]
				i++
			}
		}
	}

	if authPath != "" {
		rawAuth, err := os.ReadFile(authPath)
		if err != nil || string(rawAuth) != "vpnuser\nvpnpass\n" {
			fmt.Fprintf(os.Stderr, "unexpected auth file content: %q err=%v\n", string(rawAuth), err)
			os.Exit(2)
		}
	}

	countPath := filepath.Join(stateDir, "run_count")
	runNum := 1
	if raw, err := os.ReadFile(countPath); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
			runNum = n + 1
		}
	}
	_ = os.WriteFile(countPath, []byte(strconv.Itoa(runNum)), 0o600)

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(mgmtHost, mgmtPort), 3*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial mgmt failed: %v\n", err)
		os.Exit(3)
	}
	defer conn.Close()

	// Read initial "state on" / "state" commands from manager.
	mgmtLines := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			mgmtLines <- scanner.Text()
		}
		close(mgmtLines)
	}()

	select {
	case <-mgmtLines:
	case <-time.After(2 * time.Second):
		os.Exit(4)
	}

	fmt.Println("PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,ping 10'")
	_, _ = io.WriteString(conn, ">STATE:1700000000,CONNECTED,SUCCESS,127.0.0.1,198.51.100.1,1194,,\r\n")

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if runNum == 1 {
		for {
			if _, err := os.Stat(filepath.Join(stateDir, "trigger_exit")); err == nil {
				_ = conn.Close()
				os.Exit(1)
			}
			select {
			case <-sigCtx.Done():
				os.Exit(0)
			case line, ok := <-mgmtLines:
				if !ok || strings.Contains(line, "SIGTERM") {
					os.Exit(0)
				}
			case <-time.After(10 * time.Millisecond):
			}
		}
	}

	for {
		select {
		case <-sigCtx.Done():
			os.Exit(0)
		case line, ok := <-mgmtLines:
			if !ok || strings.Contains(line, "SIGTERM") {
				os.Exit(0)
			}
		}
	}
}
