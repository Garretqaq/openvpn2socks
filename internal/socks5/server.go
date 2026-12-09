package socks5

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"go-openvpn-socks5/internal/dialer"
)

const (
	socksVersion = 0x05

	authMethodNone     = 0x00
	authMethodUserPass = 0x02
	authMethodNoAccept = 0xFF

	userPassAuthVersion = 0x01

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess               = 0x00
	repGeneralFailure        = 0x01
	repNetworkUnreachable    = 0x03
	repHostUnreachable       = 0x04
	repConnectionRefused     = 0x05
	repCommandNotSupported   = 0x07
	repAddressTypeNotSupport = 0x08

	defaultHandshakeTimeout = 10 * time.Second
	maxUDPPacketSize        = 65535
)

// TunnelDialer abstracts VPN-aware dialing, packet creation, and DNS resolution.
type TunnelDialer interface {
	EnsureConnected() error
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
	ResolveIP(ctx context.Context, host string) (net.IP, error)
}

// Options configures the SOCKS5 server.
type Options struct {
	Addr             string
	Username         string
	Password         string
	Dialer           TunnelDialer
	HandshakeTimeout time.Duration
	Logger           *slog.Logger
}

// Server implements RFC 1928 SOCKS5 (CONNECT + UDP ASSOCIATE) and RFC 1929 auth.
type Server struct {
	opts Options
}

// NewServer constructs a SOCKS5 Server.
func NewServer(opts Options) *Server {
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = defaultHandshakeTimeout
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Server{opts: opts}
}

// ListenAndServe binds Opts.Addr and serves SOCKS5 connections until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return fmt.Errorf("listen socks5 %s: %w", s.opts.Addr, err)
	}
	s.opts.Logger.Info("SOCKS5 proxy listening", "addr", ln.Addr().String(), "auth", s.authRequired())
	return s.Serve(ctx, ln)
}

// Serve accepts connections from ln until ctx is canceled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			s.opts.Logger.Warn("socks5 accept error", "error", err)
			continue
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleConn(ctx, conn)
		}()
	}
}

func (s *Server) authRequired() bool {
	return s.opts.Username != "" || s.opts.Password != ""
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	closeWatcher := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer closeWatcher()

	if err := conn.SetDeadline(time.Now().Add(s.opts.HandshakeTimeout)); err != nil {
		return
	}

	if err := s.negotiateAuth(conn); err != nil {
		s.opts.Logger.Debug("socks5 auth failed", "remote", conn.RemoteAddr().String(), "error", err)
		return
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVersion {
		return
	}
	cmd := hdr[1]
	atyp := hdr[3]

	host, port, err := readAddressPort(conn, atyp)
	if err != nil {
		if errors.Is(err, errUnsupportedATYP) {
			_ = writeReply(conn, repAddressTypeNotSupport, nil)
		}
		return
	}

	// Clear handshake deadline before handling CONNECT or UDP ASSOCIATE.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	switch cmd {
	case cmdConnect:
		s.handleConnect(ctx, conn, host, port)
	case cmdUDPAssociate:
		s.handleUDPAssociate(ctx, conn, host)
	default:
		_ = writeReply(conn, repCommandNotSupported, nil)
	}
}

func (s *Server) negotiateAuth(conn net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socksVersion {
		return fmt.Errorf("unsupported socks version %d", hdr[0])
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = conn.Write([]byte{socksVersion, authMethodNoAccept})
		return errors.New("client offered zero auth methods")
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	if !s.authRequired() {
		if !containsByte(methods, authMethodNone) {
			_, _ = conn.Write([]byte{socksVersion, authMethodNoAccept})
			return errors.New("client did not offer no-auth method")
		}
		_, err := conn.Write([]byte{socksVersion, authMethodNone})
		return err
	}

	if !containsByte(methods, authMethodUserPass) {
		_, _ = conn.Write([]byte{socksVersion, authMethodNoAccept})
		return errors.New("client did not offer username/password auth")
	}
	if _, err := conn.Write([]byte{socksVersion, authMethodUserPass}); err != nil {
		return err
	}

	var authHdr [2]byte
	if _, err := io.ReadFull(conn, authHdr[:]); err != nil {
		return err
	}
	if authHdr[0] != userPassAuthVersion {
		_, _ = conn.Write([]byte{userPassAuthVersion, 0x01})
		return fmt.Errorf("unsupported auth subnegotiation version %d", authHdr[0])
	}

	user := make([]byte, int(authHdr[1]))
	if _, err := io.ReadFull(conn, user); err != nil {
		return err
	}

	var passLen [1]byte
	if _, err := io.ReadFull(conn, passLen[:]); err != nil {
		return err
	}
	pass := make([]byte, int(passLen[0]))
	if _, err := io.ReadFull(conn, pass); err != nil {
		return err
	}

	userOK := subtle.ConstantTimeCompare(user, []byte(s.opts.Username)) == 1
	passOK := subtle.ConstantTimeCompare(pass, []byte(s.opts.Password)) == 1
	if !userOK || !passOK {
		_, _ = conn.Write([]byte{userPassAuthVersion, 0x01})
		return errors.New("invalid username or password")
	}

	_, err := conn.Write([]byte{userPassAuthVersion, 0x00})
	return err
}

func (s *Server) handleConnect(ctx context.Context, client net.Conn, host string, port uint16) {
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	upstream, err := s.opts.Dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		s.opts.Logger.Debug("socks5 connect failed", "target", target, "error", err)
		_ = writeReply(client, mapDialErrorToReply(err), nil)
		return
	}
	defer upstream.Close()

	if err := writeReply(client, repSuccess, upstream.LocalAddr()); err != nil {
		return
	}

	s.opts.Logger.Debug("socks5 connect established", "client", client.RemoteAddr().String(), "target", target)
	proxyBidirectional(ctx, client, upstream)
}

func (s *Server) handleUDPAssociate(ctx context.Context, tcpConn net.Conn, reqHost string) {
	if err := s.opts.Dialer.EnsureConnected(); err != nil {
		_ = writeReply(tcpConn, repNetworkUnreachable, nil)
		return
	}

	var localIP net.IP
	if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
		localIP = ta.IP
	}
	clientRelay, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		_ = writeReply(tcpConn, repGeneralFailure, nil)
		return
	}
	defer clientRelay.Close()

	if err := writeReply(tcpConn, repSuccess, clientRelay.LocalAddr()); err != nil {
		return
	}

	var tcpClientIP net.IP
	if ra, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok {
		tcpClientIP = ra.IP
	}
	reqIP := net.ParseIP(reqHost)
	if reqIP != nil && reqIP.IsUnspecified() {
		reqIP = nil
	}

	relay := &udpRelay{
		ctx:         ctx,
		dialer:      s.opts.Dialer,
		logger:      s.opts.Logger,
		clientRelay: clientRelay,
		tcpClientIP: tcpClientIP,
		reqIP:       reqIP,
	}
	defer relay.closeOutbound()

	// Tie UDP association lifetime to the TCP control connection and ctx.
	relayCtx, cancelRelay := context.WithCancel(ctx)
	defer cancelRelay()

	stopRelayWatcher := context.AfterFunc(relayCtx, func() {
		_ = clientRelay.Close()
		relay.closeOutbound()
	})
	defer stopRelayWatcher()

	go func() {
		_, _ = io.Copy(io.Discard, tcpConn)
		cancelRelay()
	}()

	relay.serveClientLoop(relayCtx)
}

type udpRelay struct {
	ctx         context.Context
	dialer      TunnelDialer
	logger      *slog.Logger
	clientRelay *net.UDPConn
	tcpClientIP net.IP
	reqIP       net.IP

	mu         sync.Mutex
	clientAddr *net.UDPAddr
	out4       net.PacketConn
	out6       net.PacketConn
	wg         sync.WaitGroup
}

func (r *udpRelay) closeOutbound() {
	r.mu.Lock()
	o4 := r.out4
	o6 := r.out6
	r.out4 = nil
	r.out6 = nil
	r.mu.Unlock()

	if o4 != nil {
		_ = o4.Close()
	}
	if o6 != nil {
		_ = o6.Close()
	}
}

func (r *udpRelay) isAllowedSender(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if r.tcpClientIP != nil && ip.Equal(r.tcpClientIP) {
		return true
	}
	if r.reqIP != nil && ip.Equal(r.reqIP) {
		return true
	}
	return false
}

func (r *udpRelay) serveClientLoop(ctx context.Context) {
	defer r.wg.Wait()

	buf := make([]byte, maxUDPPacketSize)
	for {
		n, srcAddr, err := r.clientRelay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !r.isAllowedSender(srcAddr.IP) {
			continue
		}

		r.mu.Lock()
		r.clientAddr = srcAddr
		r.mu.Unlock()

		host, port, payload, ok := parseUDPPacket(buf[:n])
		if !ok {
			continue
		}

		if err := r.dialer.EnsureConnected(); err != nil {
			r.logger.Debug("udp packet dropped by kill switch", "error", err)
			continue
		}

		dstIP := net.ParseIP(host)
		if dstIP == nil {
			resolved, err := r.dialer.ResolveIP(ctx, host)
			if err != nil {
				r.logger.Debug("udp dns resolve failed", "host", host, "error", err)
				continue
			}
			dstIP = resolved
		}

		outConn, err := r.getOrCreateOutbound(ctx, dstIP.To4() == nil)
		if err != nil {
			r.logger.Debug("udp outbound socket error", "error", err)
			continue
		}

		_, _ = outConn.WriteTo(payload, &net.UDPAddr{IP: dstIP, Port: int(port)})
	}
}

func (r *udpRelay) getOrCreateOutbound(ctx context.Context, isV6 bool) (net.PacketConn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if isV6 {
		if r.out6 != nil {
			return r.out6, nil
		}
		pc, err := r.dialer.ListenPacket(ctx, "udp6", ":0")
		if err != nil {
			return nil, err
		}
		r.out6 = pc
		r.wg.Add(1)
		go r.pumpRemote(pc)
		return pc, nil
	}

	if r.out4 != nil {
		return r.out4, nil
	}
	pc, err := r.dialer.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return nil, err
	}
	r.out4 = pc
	r.wg.Add(1)
	go r.pumpRemote(pc)
	return pc, nil
}

func (r *udpRelay) pumpRemote(pc net.PacketConn) {
	defer r.wg.Done()

	buf := make([]byte, maxUDPPacketSize)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if err := r.dialer.EnsureConnected(); err != nil {
			continue
		}

		r.mu.Lock()
		clientAddr := r.clientAddr
		r.mu.Unlock()
		if clientAddr == nil {
			continue
		}

		ua, ok := remoteAddr.(*net.UDPAddr)
		if !ok {
			continue
		}
		pkt := encodeUDPPacket(ua.IP, uint16(ua.Port), buf[:n])
		_, _ = r.clientRelay.WriteToUDP(pkt, clientAddr)
	}
}

func proxyBidirectional(ctx context.Context, a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	stopWatcher := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stopWatcher()

	go copySide(b, a)
	go copySide(a, b)
	wg.Wait()
}

var errUnsupportedATYP = errors.New("unsupported address type")

func readAddressPort(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", 0, err
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, errUnsupportedATYP
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return host, port, nil
}

func writeReply(w io.Writer, rep byte, addr net.Addr) error {
	var ip net.IP
	var port int
	switch v := addr.(type) {
	case *net.TCPAddr:
		ip = v.IP
		port = v.Port
	case *net.UDPAddr:
		ip = v.IP
		port = v.Port
	}

	if ip4 := ip.To4(); ip4 != nil {
		var buf [10]byte
		buf[0] = socksVersion
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = atypIPv4
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], uint16(port))
		_, err := w.Write(buf[:])
		return err
	}

	if ip16 := ip.To16(); ip16 != nil {
		var buf [22]byte
		buf[0] = socksVersion
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = atypIPv6
		copy(buf[4:20], ip16)
		binary.BigEndian.PutUint16(buf[20:22], uint16(port))
		_, err := w.Write(buf[:])
		return err
	}

	var buf [10]byte
	buf[0] = socksVersion
	buf[1] = rep
	buf[2] = 0x00
	buf[3] = atypIPv4
	_, err := w.Write(buf[:])
	return err
}

func parseUDPPacket(pkt []byte) (host string, port uint16, payload []byte, ok bool) {
	if len(pkt) < 4 {
		return "", 0, nil, false
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return "", 0, nil, false
	}
	// Fragmented UDP packets are not supported per RFC 1928 optional handling.
	if pkt[2] != 0x00 {
		return "", 0, nil, false
	}

	idx := 4
	switch pkt[3] {
	case atypIPv4:
		if len(pkt) < idx+4+2 {
			return "", 0, nil, false
		}
		host = net.IP(pkt[idx : idx+4]).String()
		idx += 4
	case atypDomain:
		if len(pkt) < idx+1 {
			return "", 0, nil, false
		}
		l := int(pkt[idx])
		idx++
		if len(pkt) < idx+l+2 {
			return "", 0, nil, false
		}
		host = string(pkt[idx : idx+l])
		idx += l
	case atypIPv6:
		if len(pkt) < idx+16+2 {
			return "", 0, nil, false
		}
		host = net.IP(pkt[idx : idx+16]).String()
		idx += 16
	default:
		return "", 0, nil, false
	}

	port = binary.BigEndian.Uint16(pkt[idx : idx+2])
	idx += 2
	return host, port, pkt[idx:], true
}

func encodeUDPPacket(ip net.IP, port uint16, payload []byte) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		out := make([]byte, 10+len(payload))
		out[3] = atypIPv4
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], port)
		copy(out[10:], payload)
		return out
	}

	ip16 := ip.To16()
	if ip16 == nil {
		ip16 = net.IPv6zero
	}
	out := make([]byte, 22+len(payload))
	out[3] = atypIPv6
	copy(out[4:20], ip16)
	binary.BigEndian.PutUint16(out[20:22], port)
	copy(out[22:], payload)
	return out
}

func mapDialErrorToReply(err error) byte {
	if errors.Is(err, dialer.ErrVPNNotConnected) {
		return repNetworkUnreachable
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return repConnectionRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return repNetworkUnreachable
	}
	if errors.Is(err, syscall.EHOSTUNREACH) {
		return repHostUnreachable
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return repHostUnreachable
	}
	return repGeneralFailure
}

func containsByte(b []byte, target byte) bool {
	for _, v := range b {
		if v == target {
			return true
		}
	}
	return false
}
