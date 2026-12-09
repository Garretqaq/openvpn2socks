package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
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

func startSOCKS5TestServer(t *testing.T, user, pass string, d TunnelDialer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(Options{
		Username:         user,
		Password:         pass,
		Dialer:           d,
		HandshakeTimeout: 3 * time.Second,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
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
			t.Errorf("socks5 server did not shut down cleanly")
		}
	})

	return ln.Addr().String()
}

func startTCPEchoServer(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func startUDPEchoServer(t *testing.T) (string, int) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()

	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port
}

func startLoopbackDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 17 {
				return
			}
			idx := 12
			for idx < n {
				l := int(buf[idx])
				idx++
				if l == 0 || idx+l > n {
					break
				}
				idx += l
			}
			if idx+4 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[idx : idx+2])
			qEnd := idx + 4
			resp := make([]byte, qEnd)
			copy(resp[:2], buf[:2])
			resp[2] = 0x81 | (buf[2] & 0x01)
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[4:6], 1)
			copy(resp[12:], buf[12:qEnd])
			if qtype == 1 {
				binary.BigEndian.PutUint16(resp[6:8], 1)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func socks5ReadReply(t *testing.T, r io.Reader) (byte, string, uint16) {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read reply hdr: %v", err)
	}
	if hdr[0] != socksVersion {
		t.Fatalf("unexpected reply version %d", hdr[0])
	}
	host, port, err := readAddressPort(r, hdr[3])
	if err != nil {
		t.Fatalf("read reply addr: %v", err)
	}
	return hdr[1], host, port
}

func TestSOCKS5ConnectNoAuthIPv4AndDomain(t *testing.T) {
	dnsAddr := startLoopbackDNSServer(t)
	st := &testStatus{}
	st.SetConnected(true)

	d := dialer.New(dialer.Options{
		Status:     st,
		KillSwitch: true,
		DNSServers: []string{dnsAddr},
		Timeout:    3 * time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	proxyAddr := startSOCKS5TestServer(t, "", "", d)
	echoIP, echoPort := startTCPEchoServer(t)

	// 1. IPv4 CONNECT
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected method resp %v", methodResp)
	}

	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(echoIP).To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(echoPort))
	_, _ = conn.Write(req)

	rep, _, _ := socks5ReadReply(t, conn)
	if rep != repSuccess {
		t.Fatalf("expected rep=0x00, got 0x%02x", rep)
	}

	msg := []byte("hello-ipv4-socks5")
	_, _ = conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %q, want %q", got, msg)
	}

	// 2. Domain CONNECT (resolved through custom DNS server -> 127.0.0.1)
	conn2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 2: %v", err)
	}
	defer conn2.Close()

	_, _ = conn2.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(conn2, methodResp[:]); err != nil {
		t.Fatalf("read method 2: %v", err)
	}

	domain := "echo.vpn.test"
	req2 := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	req2 = append(req2, domain...)
	req2 = binary.BigEndian.AppendUint16(req2, uint16(echoPort))
	_, _ = conn2.Write(req2)

	rep2, _, _ := socks5ReadReply(t, conn2)
	if rep2 != repSuccess {
		t.Fatalf("expected domain rep=0x00, got 0x%02x", rep2)
	}

	msg2 := []byte("hello-domain-socks5")
	_, _ = conn2.Write(msg2)
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(conn2, got2); err != nil {
		t.Fatalf("read domain echo: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("domain echo mismatch: got %q, want %q", got2, msg2)
	}
}

func TestSOCKS5UsernamePasswordAuth(t *testing.T) {
	st := &testStatus{}
	st.SetConnected(true)
	d := dialer.New(dialer.Options{Status: st, KillSwitch: true, Timeout: 2 * time.Second})
	proxyAddr := startSOCKS5TestServer(t, "alice", "s3cr3t", d)
	echoIP, echoPort := startTCPEchoServer(t)

	// Invalid credentials
	badConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial bad auth: %v", err)
	}
	defer badConn.Close()
	_, _ = badConn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	var m [2]byte
	if _, err := io.ReadFull(badConn, m[:]); err != nil {
		t.Fatalf("read auth method: %v", err)
	}
	if m != [2]byte{0x05, 0x02} {
		t.Fatalf("expected user/pass method 0x02, got %v", m)
	}
	_, _ = badConn.Write([]byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 5, 'w', 'r', 'o', 'n', 'g'})
	var authResp [2]byte
	if _, err := io.ReadFull(badConn, authResp[:]); err != nil {
		t.Fatalf("read bad auth resp: %v", err)
	}
	if authResp[1] == 0x00 {
		t.Fatal("expected auth rejection for wrong password")
	}

	// Valid credentials
	okConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial ok auth: %v", err)
	}
	defer okConn.Close()
	_, _ = okConn.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(okConn, m[:]); err != nil {
		t.Fatalf("read ok auth method: %v", err)
	}
	_, _ = okConn.Write([]byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'})
	if _, err := io.ReadFull(okConn, authResp[:]); err != nil {
		t.Fatalf("read ok auth resp: %v", err)
	}
	if authResp != [2]byte{0x01, 0x00} {
		t.Fatalf("expected auth success {1,0}, got %v", authResp)
	}

	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(echoIP).To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(echoPort))
	_, _ = okConn.Write(req)

	rep, _, _ := socks5ReadReply(t, okConn)
	if rep != repSuccess {
		t.Fatalf("expected rep=0x00 after auth, got 0x%02x", rep)
	}
}

func TestSOCKS5UDPAssociateAndLifecycle(t *testing.T) {
	st := &testStatus{}
	st.SetConnected(true)
	d := dialer.New(dialer.Options{Status: st, KillSwitch: true, Timeout: 2 * time.Second})
	proxyAddr := startSOCKS5TestServer(t, "", "", d)
	udpEchoIP, udpEchoPort := startUDPEchoServer(t)

	tcpConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}

	_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00})
	var m [2]byte
	if _, err := io.ReadFull(tcpConn, m[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}

	// UDP ASSOCIATE with 0.0.0.0:0
	_, _ = tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	rep, relayHost, relayPort := socks5ReadReply(t, tcpConn)
	if rep != repSuccess {
		t.Fatalf("expected UDP ASSOCIATE rep=0x00, got 0x%02x", rep)
	}

	udpClient, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP:   net.ParseIP(relayHost),
		Port: int(relayPort),
	})
	if err != nil {
		t.Fatalf("dial udp relay: %v", err)
	}
	defer udpClient.Close()

	payload := []byte("udp-ping-via-socks5")
	pkt := encodeUDPPacket(net.ParseIP(udpEchoIP), uint16(udpEchoPort), payload)
	if _, err := udpClient.Write(pkt); err != nil {
		t.Fatalf("write udp packet: %v", err)
	}

	_ = udpClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBuf := make([]byte, 4096)
	n, err := udpClient.Read(respBuf)
	if err != nil {
		t.Fatalf("read udp response: %v", err)
	}
	gotHost, gotPort, gotPayload, ok := parseUDPPacket(respBuf[:n])
	if !ok {
		t.Fatalf("failed to parse socks5 udp reply")
	}
	if gotHost != udpEchoIP || int(gotPort) != udpEchoPort || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("unexpected udp reply: host=%s port=%d payload=%q", gotHost, gotPort, gotPayload)
	}

	// Closing TCP control connection must terminate the UDP relay.
	_ = tcpConn.Close()
	time.Sleep(100 * time.Millisecond)

	_, _ = udpClient.Write(pkt)
	_ = udpClient.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := udpClient.Read(respBuf); err == nil {
		t.Fatal("expected UDP relay to stop responding after TCP control connection closed")
	}
}

func TestSOCKS5KillSwitchAndUnsupportedCommand(t *testing.T) {
	st := &testStatus{}
	st.SetConnected(false)
	d := dialer.New(dialer.Options{Status: st, KillSwitch: true, Timeout: 2 * time.Second})
	proxyAddr := startSOCKS5TestServer(t, "", "", d)

	// 1. CONNECT blocked by kill switch -> 0x03
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var m [2]byte
	_, _ = io.ReadFull(conn, m[:])
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	rep, _, _ := socks5ReadReply(t, conn)
	_ = conn.Close()
	if rep != repNetworkUnreachable {
		t.Fatalf("expected CONNECT reply 0x03 when kill switch active, got 0x%02x", rep)
	}

	// 2. UDP ASSOCIATE blocked by kill switch -> 0x03
	conn2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 2: %v", err)
	}
	_, _ = conn2.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(conn2, m[:])
	_, _ = conn2.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	rep2, _, _ := socks5ReadReply(t, conn2)
	_ = conn2.Close()
	if rep2 != repNetworkUnreachable {
		t.Fatalf("expected UDP ASSOCIATE reply 0x03 when kill switch active, got 0x%02x", rep2)
	}

	// 3. Unsupported command (BIND = 0x02) -> 0x07
	st.SetConnected(true)
	conn3, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 3: %v", err)
	}
	defer conn3.Close()
	_, _ = conn3.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(conn3, m[:])
	_, _ = conn3.Write([]byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	rep3, _, _ := socks5ReadReply(t, conn3)
	if rep3 != repCommandNotSupported {
		t.Fatalf("expected BIND reply 0x07, got 0x%02x", rep3)
	}
}
