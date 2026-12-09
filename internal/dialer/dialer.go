package dialer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"time"

	"go-openvpn-socks5/internal/openvpn"
)

// ErrVPNNotConnected is returned when the Kill Switch blocks traffic because
// the OpenVPN tunnel is not in the CONNECTED state.
var ErrVPNNotConnected = errors.New("openvpn tunnel is not connected")

// StatusProvider supplies live OpenVPN connection state.
type StatusProvider interface {
	Status() openvpn.Status
}

// Options configures the VPN-aware outbound dialer.
type Options struct {
	Status        StatusProvider
	KillSwitch    bool
	BindInterface string
	DNSServers    []string
	AutoDNS       bool
	Timeout       time.Duration
	Logger        *slog.Logger
}

// Dialer dials outbound TCP/UDP connections and resolves DNS with Kill Switch,
// optional interface binding, and OpenVPN pushed-DNS support.
type Dialer struct {
	opts Options
}

// New creates a new Dialer.
func New(opts Options) *Dialer {
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Dialer{opts: opts}
}

// EnsureConnected enforces the Kill Switch when enabled.
func (d *Dialer) EnsureConnected() error {
	if d.opts.KillSwitch && d.opts.Status != nil && !d.opts.Status.Status().IsConnected() {
		return ErrVPNNotConnected
	}
	return nil
}

// ResolveIP resolves host to a single preferred IP address.
func (d *Dialer) ResolveIP(ctx context.Context, host string) (net.IP, error) {
	ips, err := d.ResolveIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found for %q", host)
	}
	return ips[0], nil
}

// ResolveIPs resolves host to candidate IP addresses using configured DNS servers,
// OpenVPN pushed DNS servers (if AutoDNS), or the system resolver.
func (d *Dialer) ResolveIPs(ctx context.Context, host string) ([]net.IP, error) {
	if err := d.EnsureConnected(); err != nil {
		return nil, err
	}

	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(cleanHost); ip != nil {
		return []net.IP{ip}, nil
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.opts.Timeout)
		defer cancel()
	}

	preferIPv4 := true
	if d.opts.Status != nil && d.opts.Status.Status().LocalIPv6 != "" {
		preferIPv4 = false
	}

	servers := d.effectiveDNSServers()
	if len(servers) == 0 {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
		return orderIPAddrs(addrs, preferIPv4), nil
	}

	var lastErr error
	for _, srv := range servers {
		serverAddr := srv
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				return d.dialRaw(dialCtx, network, serverAddr)
			},
		}
		addrs, err := resolver.LookupIPAddr(ctx, cleanHost)
		if err == nil && len(addrs) > 0 {
			return orderIPAddrs(addrs, preferIPv4), nil
		}
		if err != nil {
			lastErr = err
			d.opts.Logger.Debug("dns lookup failed", "server", serverAddr, "host", cleanHost, "error", err)
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("dns lookup returned no addresses for %q", cleanHost)
}

// DialContext dials network/address after checking the Kill Switch and resolving
// domain names through the tunnel DNS configuration.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.EnsureConnected(); err != nil {
		return nil, err
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.opts.Timeout)
		defer cancel()
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", address, err)
	}

	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return d.dialRaw(ctx, narrowNetwork(network, ip), net.JoinHostPort(ip.String(), port))
	}

	ips, err := d.ResolveIPs(ctx, host)
	if err != nil {
		return nil, err
	}

	candidates := filterIPsByNetwork(ips, network)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no %s addresses resolved for %q", network, host)
	}

	var lastErr error
	for _, ip := range candidates {
		conn, err := d.dialRaw(ctx, narrowNetwork(network, ip), net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// ListenPacket opens a local outbound packet socket optionally bound to the VPN interface.
func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if err := d.EnsureConnected(); err != nil {
		return nil, err
	}
	lc := net.ListenConfig{
		Control: d.controlFunc(),
	}
	return lc.ListenPacket(ctx, network, address)
}

func (d *Dialer) dialRaw(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.EnsureConnected(); err != nil {
		return nil, err
	}

	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			network = narrowNetwork(network, ip)
		}
	}

	nd := net.Dialer{
		Timeout: d.opts.Timeout,
		Control: d.controlFunc(),
	}
	return nd.DialContext(ctx, network, address)
}

func (d *Dialer) controlFunc() func(network, address string, c syscall.RawConn) error {
	iface := d.effectiveInterface()
	if iface == "" {
		return nil
	}
	return bindControl(iface)
}

func (d *Dialer) effectiveInterface() string {
	iface := strings.TrimSpace(d.opts.BindInterface)
	if iface == "" {
		return ""
	}
	if strings.EqualFold(iface, "auto") {
		if d.opts.Status == nil {
			return ""
		}
		st := d.opts.Status.Status()
		if st.Interface != "" {
			return st.Interface
		}
		if st.LocalIP != "" {
			return openvpn.FindInterfaceByIP(st.LocalIP)
		}
		return ""
	}
	return iface
}

func (d *Dialer) effectiveDNSServers() []string {
	if len(d.opts.DNSServers) > 0 {
		return d.opts.DNSServers
	}
	if d.opts.AutoDNS && d.opts.Status != nil {
		st := d.opts.Status.Status()
		if len(st.PushedDNS) > 0 {
			servers := make([]string, 0, len(st.PushedDNS))
			for _, ip := range st.PushedDNS {
				if _, _, err := net.SplitHostPort(ip); err == nil {
					servers = append(servers, ip)
				} else {
					servers = append(servers, net.JoinHostPort(strings.Trim(ip, "[]"), "53"))
				}
			}
			return servers
		}
	}
	return nil
}

func orderIPAddrs(addrs []net.IPAddr, preferIPv4 bool) []net.IP {
	v4 := make([]net.IP, 0, len(addrs))
	v6 := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		if ipv4 := a.IP.To4(); ipv4 != nil {
			v4 = append(v4, ipv4)
		} else {
			v6 = append(v6, a.IP)
		}
	}
	if preferIPv4 {
		return append(v4, v6...)
	}
	return append(v6, v4...)
}

func filterIPsByNetwork(ips []net.IP, network string) []net.IP {
	switch network {
	case "tcp4", "udp4":
		out := make([]net.IP, 0, len(ips))
		for _, ip := range ips {
			if ip.To4() != nil {
				out = append(out, ip)
			}
		}
		return out
	case "tcp6", "udp6":
		out := make([]net.IP, 0, len(ips))
		for _, ip := range ips {
			if ip.To4() == nil {
				out = append(out, ip)
			}
		}
		return out
	default:
		return ips
	}
}

func narrowNetwork(network string, ip net.IP) string {
	isV4 := ip.To4() != nil
	switch network {
	case "tcp":
		if isV4 {
			return "tcp4"
		}
		return "tcp6"
	case "udp":
		if isV4 {
			return "udp4"
		}
		return "udp6"
	default:
		return network
	}
}
