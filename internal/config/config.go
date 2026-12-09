package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration loaded from environment variables and CLI flags.
type Config struct {
	OVPNConfig    string
	OVPNBinary    string
	OVPNAuthFile  string
	OVPNUser      string
	OVPNPass      string
	OVPNExtraArgs []string

	SOCKS5Addr string
	HTTPAddr   string
	HealthAddr string

	ProxyUser string
	ProxyPass string

	BindInterface string
	DNSServers    []string
	AutoDNS       bool
	KillSwitch    bool
	DialTimeout   time.Duration
	ProxyOnly     bool
	LogLevel      string
}

// Load parses configuration from environment variables with CLI flags overriding env values.
func Load(args []string) (Config, error) {
	return load(args, os.Stderr)
}

func load(args []string, errOut io.Writer) (Config, error) {
	defaultAutoDNS, err := envBool("AUTO_DNS", true)
	if err != nil {
		return Config{}, err
	}
	defaultKillSwitch, err := envBool("KILL_SWITCH", true)
	if err != nil {
		return Config{}, err
	}
	defaultProxyOnly, err := envBool("PROXY_ONLY", false)
	if err != nil {
		return Config{}, err
	}
	defaultDialTimeout, err := envDuration("DIAL_TIMEOUT", 15*time.Second)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		OVPNConfig:    envOrDefault("OVPN_CONFIG", ""),
		OVPNBinary:    envOrDefault("OVPN_BINARY", "openvpn"),
		OVPNAuthFile:  envOrDefault("OVPN_AUTH_FILE", ""),
		OVPNUser:      envOrDefault("OVPN_USER", ""),
		OVPNPass:      envOrDefault("OVPN_PASS", ""),
		SOCKS5Addr:    envOrDefault("SOCKS5_ADDR", ":1080"),
		HTTPAddr:      envOrDefault("HTTP_ADDR", ""),
		HealthAddr:    envOrDefault("HEALTH_ADDR", ""),
		ProxyUser:     envOrDefault("PROXY_USER", ""),
		ProxyPass:     envOrDefault("PROXY_PASS", ""),
		BindInterface: envOrDefault("BIND_INTERFACE", ""),
		AutoDNS:       defaultAutoDNS,
		KillSwitch:    defaultKillSwitch,
		DialTimeout:   defaultDialTimeout,
		ProxyOnly:     defaultProxyOnly,
		LogLevel:      envOrDefault("LOG_LEVEL", "info"),
	}

	extraArgsRaw := envOrDefault("OVPN_EXTRA_ARGS", "")
	dnsRaw := envOrDefault("DNS_SERVERS", "")

	fs := flag.NewFlagSet("ovpn-socks5", flag.ContinueOnError)
	fs.SetOutput(errOut)

	fs.StringVar(&cfg.OVPNConfig, "config", cfg.OVPNConfig, "path to .ovpn configuration file (env: OVPN_CONFIG)")
	fs.StringVar(&cfg.OVPNBinary, "openvpn-bin", cfg.OVPNBinary, "path or name of openvpn binary (env: OVPN_BINARY)")
	fs.StringVar(&cfg.OVPNAuthFile, "auth-file", cfg.OVPNAuthFile, "path to openvpn auth-user-pass file (env: OVPN_AUTH_FILE)")
	fs.StringVar(&cfg.OVPNUser, "ovpn-user", cfg.OVPNUser, "openvpn username (env: OVPN_USER)")
	fs.StringVar(&cfg.OVPNPass, "ovpn-pass", cfg.OVPNPass, "openvpn password (env: OVPN_PASS)")
	fs.StringVar(&extraArgsRaw, "openvpn-args", extraArgsRaw, "space-separated extra arguments passed to openvpn (env: OVPN_EXTRA_ARGS)")

	fs.StringVar(&cfg.SOCKS5Addr, "socks5-addr", cfg.SOCKS5Addr, "SOCKS5 listen address, empty to disable (env: SOCKS5_ADDR)")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", cfg.HTTPAddr, "HTTP/HTTPS CONNECT proxy listen address, empty to disable (env: HTTP_ADDR)")
	fs.StringVar(&cfg.HealthAddr, "health-addr", cfg.HealthAddr, "health check HTTP listen address, empty to disable (env: HEALTH_ADDR)")
	fs.StringVar(&cfg.ProxyUser, "proxy-user", cfg.ProxyUser, "proxy authentication username (env: PROXY_USER)")
	fs.StringVar(&cfg.ProxyPass, "proxy-pass", cfg.ProxyPass, "proxy authentication password (env: PROXY_PASS)")

	fs.StringVar(&cfg.BindInterface, "bind-interface", cfg.BindInterface, "bind outbound sockets to interface: '', 'auto', or interface name (env: BIND_INTERFACE)")
	fs.StringVar(&dnsRaw, "dns", dnsRaw, "comma-separated custom DNS servers, e.g. 1.1.1.1:53,8.8.8.8 (env: DNS_SERVERS)")
	fs.BoolVar(&cfg.AutoDNS, "auto-dns", cfg.AutoDNS, "use DNS servers pushed by OpenVPN when -dns is empty (env: AUTO_DNS)")
	fs.BoolVar(&cfg.KillSwitch, "kill-switch", cfg.KillSwitch, "block all proxy traffic unless OpenVPN is CONNECTED (env: KILL_SWITCH)")
	fs.DurationVar(&cfg.DialTimeout, "dial-timeout", cfg.DialTimeout, "outbound dial timeout (env: DIAL_TIMEOUT)")
	fs.BoolVar(&cfg.ProxyOnly, "proxy-only", cfg.ProxyOnly, "run proxy servers only without launching openvpn (env: PROXY_ONLY)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "log level: debug, info, warn, error (env: LOG_LEVEL)")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	cfg.OVPNExtraArgs = strings.Fields(extraArgsRaw)
	dnsServers, err := ParseDNSServers(dnsRaw)
	if err != nil {
		return Config{}, fmt.Errorf("invalid DNS configuration: %w", err)
	}
	cfg.DNSServers = dnsServers
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that the loaded configuration is consistent and runnable.
func (c Config) Validate() error {
	if !c.ProxyOnly && strings.TrimSpace(c.OVPNConfig) == "" {
		return errors.New("openvpn config path is required (-config or OVPN_CONFIG) unless -proxy-only is set")
	}
	if !c.ProxyOnly && strings.TrimSpace(c.OVPNBinary) == "" {
		return errors.New("openvpn binary must not be empty")
	}
	if strings.TrimSpace(c.SOCKS5Addr) == "" && strings.TrimSpace(c.HTTPAddr) == "" {
		return errors.New("at least one of -socks5-addr or -http-addr must be set")
	}
	if (c.ProxyUser == "") != (c.ProxyPass == "") {
		return errors.New("proxy-user and proxy-pass must both be set or both be empty")
	}
	if (c.OVPNUser == "") != (c.OVPNPass == "") {
		return errors.New("ovpn-user and ovpn-pass must both be set or both be empty")
	}
	if c.DialTimeout <= 0 {
		return errors.New("dial-timeout must be positive")
	}
	if _, err := ParseLogLevel(c.LogLevel); err != nil {
		return err
	}
	return nil
}

// ParseLogLevel converts a string level name into slog.Level.
func ParseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (expected debug, info, warn, or error)", level)
	}
}

// ParseDNSServers splits a comma-separated list of DNS endpoints and appends :53 if port is omitted.
func ParseDNSServers(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	servers := make([]string, 0, len(parts))
	for _, p := range parts {
		token := strings.TrimSpace(p)
		if token == "" {
			continue
		}
		if host, port, err := net.SplitHostPort(token); err == nil {
			if host == "" || port == "" {
				return nil, fmt.Errorf("invalid DNS address %q", token)
			}
			servers = append(servers, net.JoinHostPort(host, port))
			continue
		}
		trimmed := strings.Trim(token, "[]")
		if trimmed == "" {
			return nil, fmt.Errorf("invalid DNS address %q", token)
		}
		servers = append(servers, net.JoinHostPort(trimmed, "53"))
	}
	return servers, nil
}

func envOrDefault(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envBool(key string, def bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, fmt.Errorf("invalid boolean for %s=%q: %w", key, v, err)
	}
	return b, nil
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("invalid duration for %s=%q: %w", key, v, err)
	}
	return d, nil
}
