package httpproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"go-openvpn-socks5/internal/dialer"
	"go-openvpn-socks5/internal/openvpn"
)

type testStatus struct {
	mu sync.RWMutex
	st openvpn.Status
}

func (s *testStatus) SetConnected(connected bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if connected {
		s.st = openvpn.Status{State: "CONNECTED", Description: "SUCCESS"}
	} else {
		s.st = openvpn.Status{State: "DISCONNECTED"}
	}
}

func (s *testStatus) Status() openvpn.Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.Clone()
}

func startHTTPProxyTestServer(t *testing.T, user, pass string, d Dialer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http proxy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(Options{
		Username: user,
		Password: pass,
		Dialer:   d,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("http proxy did not shut down cleanly")
		}
	})
	return ln.Addr().String()
}

func TestHTTPProxyPlainAndConnect(t *testing.T) {
	st := &testStatus{}
	st.SetConnected(true)
	d := dialer.New(dialer.Options{Status: st, KillSwitch: true, Timeout: 2 * time.Second})
	proxyAddr := startHTTPProxyTestServer(t, "", "", d)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization should have been stripped")
		}
		_, _ = io.WriteString(w, "ok-plain-http")
	}))
	defer backend.Close()

	// 1. Plain HTTP GET via http.Client proxy
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get(backend.URL)
	if err != nil {
		t.Fatalf("plain HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok-plain-http" {
		t.Fatalf("unexpected plain response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 2. CONNECT tunnel to TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	_, _ = io.WriteString(conn, "CONNECT "+echoLn.Addr().String()+" HTTP/1.1\r\nHost: "+echoLn.Addr().String()+"\r\n\r\n")
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = connectResp.Body.Close()
	if connectResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on CONNECT, got %d", connectResp.StatusCode)
	}

	_, _ = io.WriteString(conn, "hello-connect")
	buf := make([]byte, len("hello-connect"))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read tunnel echo: %v", err)
	}
	if string(buf) != "hello-connect" {
		t.Fatalf("tunnel echo mismatch: got %q", string(buf))
	}
}

func TestHTTPProxyAuthAndKillSwitch(t *testing.T) {
	st := &testStatus{}
	st.SetConnected(true)
	d := dialer.New(dialer.Options{Status: st, KillSwitch: true, Timeout: 2 * time.Second})
	proxyAddr := startHTTPProxyTestServer(t, "bob", "pw123", d)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "authed-ok")
	}))
	defer backend.Close()

	// Without credentials -> 407
	noAuthURL, _ := url.Parse("http://" + proxyAddr)
	c1 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(noAuthURL)}, Timeout: 2 * time.Second}
	resp, err := c1.Get(backend.URL)
	if err != nil {
		t.Fatalf("GET without auth err: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 without auth, got %d", resp.StatusCode)
	}

	// Wrong credentials -> 407
	badURL, _ := url.Parse("http://bob:wrong@" + proxyAddr)
	cBad := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(badURL)}, Timeout: 2 * time.Second}
	respBad, err := cBad.Get(backend.URL)
	if err != nil {
		t.Fatalf("GET with bad auth err: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 with bad auth, got %d", respBad.StatusCode)
	}

	// Valid credentials -> 200
	okURL, _ := url.Parse("http://bob:pw123@" + proxyAddr)
	cOK := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(okURL)}, Timeout: 2 * time.Second}
	respOK, err := cOK.Get(backend.URL)
	if err != nil {
		t.Fatalf("GET with valid auth err: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !strings.Contains(string(bodyOK), "authed-ok") {
		t.Fatalf("expected 200 authed-ok, got status=%d body=%q", respOK.StatusCode, string(bodyOK))
	}

	// Kill switch active -> 503 for both plain HTTP and CONNECT
	st.SetConnected(false)
	respKS, err := cOK.Get(backend.URL)
	if err != nil {
		t.Fatalf("GET under kill switch err: %v", err)
	}
	_ = respKS.Body.Close()
	if respKS.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 under kill switch for GET, got %d", respKS.StatusCode)
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy for CONNECT kill switch: %v", err)
	}
	defer conn.Close()
	authVal := base64.StdEncoding.EncodeToString([]byte("bob:pw123"))
	_, _ = io.WriteString(conn, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: Basic "+authVal+"\r\n\r\n")
	br := bufio.NewReader(conn)
	ksConnectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT kill switch response: %v", err)
	}
	_ = ksConnectResp.Body.Close()
	if ksConnectResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 under kill switch for CONNECT, got %d", ksConnectResp.StatusCode)
	}
}
