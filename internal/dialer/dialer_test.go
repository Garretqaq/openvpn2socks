package dialer

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"go-openvpn-socks5/internal/openvpn"
)

type mockStatusProvider struct {
	mu     sync.RWMutex
	status openvpn.Status
}

func (m *mockStatusProvider) Set(st openvpn.Status) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status = st
}

func (m *mockStatusProvider) Status() openvpn.Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status.Clone()
}

func TestKillSwitchBlocksAndAllows(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	sp := &mockStatusProvider{
		status: openvpn.Status{State: "CONNECTING"},
	}

	d := New(Options{
		Status:     sp,
		KillSwitch: true,
		Timeout:    2 * time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	ctx := context.Background()
	if _, err := d.DialContext(ctx, "tcp", ln.Addr().String()); !errors.Is(err, ErrVPNNotConnected) {
		t.Fatalf("expected ErrVPNNotConnected from DialContext, got %v", err)
	}
	if _, err := d.ListenPacket(ctx, "udp4", "127.0.0.1:0"); !errors.Is(err, ErrVPNNotConnected) {
		t.Fatalf("expected ErrVPNNotConnected from ListenPacket, got %v", err)
	}
	if _, err := d.ResolveIPs(ctx, "127.0.0.1"); !errors.Is(err, ErrVPNNotConnected) {
		t.Fatalf("expected ErrVPNNotConnected from ResolveIPs, got %v", err)
	}

	sp.Set(openvpn.Status{State: "CONNECTED", Description: "SUCCESS"})

	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("expected DialContext to succeed when connected, got %v", err)
	}
	_ = conn.Close()

	pc, err := d.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("expected ListenPacket to succeed when connected, got %v", err)
	}
	_ = pc.Close()

	ips, err := d.ResolveIPs(ctx, "127.0.0.1")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("unexpected ResolveIPs result: ips=%v err=%v", ips, err)
	}
}

func TestCustomDNSResolution(t *testing.T) {
	dnsAddr := startTestDNSServer(t, net.IPv4(127, 0, 0, 1))

	sp := &mockStatusProvider{
		status: openvpn.Status{State: "CONNECTED", Description: "SUCCESS"},
	}
	d := New(Options{
		Status:     sp,
		KillSwitch: true,
		DNSServers: []string{dnsAddr},
		Timeout:    3 * time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	ip, err := d.ResolveIP(context.Background(), "vpn.test")
	if err != nil {
		t.Fatalf("ResolveIP failed: %v", err)
	}
	if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("expected 127.0.0.1, got %v", ip)
	}
}

func startTestDNSServer(t *testing.T, answerIP net.IP) string {
	t.Helper()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dns udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildDNSReply(buf[:n], answerIP.To4())
			if resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	return pc.LocalAddr().String()
}

func buildDNSReply(req []byte, ip4 net.IP) []byte {
	if len(req) < 17 {
		return nil
	}
	idx := 12
	for idx < len(req) {
		l := int(req[idx])
		idx++
		if l == 0 {
			break
		}
		if idx+l > len(req) {
			return nil
		}
		idx += l
	}
	if idx+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[idx : idx+2])
	qEnd := idx + 4

	resp := make([]byte, 12+(qEnd-12))
	copy(resp[:2], req[:2])                // Transaction ID
	resp[2] = 0x81 | (req[2] & 0x01)       // QR=1, preserve RD
	resp[3] = 0x80                         // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	copy(resp[12:], req[12:qEnd])

	if qtype == 1 && len(ip4) == 4 {
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
		ans := []byte{
			0xc0, 0x0c, // Pointer to QNAME
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, 0x3c, // TTL 60s
			0x00, 0x04, // RDLENGTH 4
			ip4[0], ip4[1], ip4[2], ip4[3],
		}
		resp = append(resp, ans...)
	}
	return resp
}
