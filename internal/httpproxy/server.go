package httpproxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"go-openvpn-socks5/internal/dialer"
)

// Dialer dials outbound TCP connections through the VPN tunnel.
type Dialer interface {
	EnsureConnected() error
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options configures the HTTP / HTTPS CONNECT proxy server.
type Options struct {
	Addr     string
	Username string
	Password string
	Dialer   Dialer
	Logger   *slog.Logger
}

// Server implements an HTTP forward proxy and HTTPS CONNECT tunnel.
type Server struct {
	opts      Options
	transport *http.Transport
}

// NewServer creates an HTTP proxy Server.
func NewServer(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	s := &Server{opts: opts}
	s.transport = &http.Transport{
		DialContext:           opts.Dialer.DialContext,
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return s
}

// ListenAndServe binds Opts.Addr and serves HTTP proxy requests until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return fmt.Errorf("listen http proxy %s: %w", s.opts.Addr, err)
	}
	s.opts.Logger.Info("HTTP proxy listening", "addr", ln.Addr().String(), "auth", s.authRequired())
	return s.Serve(ctx, ln)
}

// Serve accepts connections from ln until ctx is canceled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	defer s.transport.CloseIdleConnections()

	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}

	errCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return <-errCh
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ovpn-socks5"`)
		http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) authRequired() bool {
	return s.opts.Username != "" || s.opts.Password != ""
}

func (s *Server) authorize(r *http.Request) bool {
	if !s.authRequired() {
		return true
	}
	authHeader := r.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if len(authHeader) < len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHeader[len(prefix):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.opts.Username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.Password)) == 1
	return userOK && passOK
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if target == "" {
		target = r.RequestURI
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}

	upstream, err := s.opts.Dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		writeDialError(w, err)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, brw, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstream.Close()
		return
	}

	s.opts.Logger.Debug("http CONNECT established", "target", target)
	proxyHijacked(r.Context(), clientConn, brw, upstream)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if err := s.opts.Dialer.EnsureConnected(); err != nil {
		s.transport.CloseIdleConnections()
		writeDialError(w, err)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	stripHopByHopHeaders(outReq.Header)

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		writeDialError(w, err)
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func proxyHijacked(ctx context.Context, client net.Conn, brw *bufio.ReadWriter, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()

	stopWatcher := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopWatcher()

	var clientReader io.Reader = client
	if brw != nil && brw.Reader != nil && brw.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(brw.Reader, client)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()

	wg.Wait()
}

func writeDialError(w http.ResponseWriter, err error) {
	if errors.Is(err, dialer.ErrVPNNotConnected) {
		http.Error(w, "VPN tunnel is not connected", http.StatusServiceUnavailable)
		return
	}
	http.Error(w, err.Error(), http.StatusBadGateway)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if connHeader := h.Get("Connection"); connHeader != "" {
		for _, field := range strings.Split(connHeader, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
