package config

import (
	"io"
	"testing"
	"time"
)

func TestLoadEnvAndFlagOverride(t *testing.T) {
	t.Setenv("OVPN_CONFIG", "/env/client.ovpn")
	t.Setenv("SOCKS5_ADDR", ":1088")
	t.Setenv("DNS_SERVERS", "1.1.1.1,8.8.8.8:5353,[2606:4700:4700::1111]")
	t.Setenv("KILL_SWITCH", "false")
	t.Setenv("DIAL_TIMEOUT", "20s")
	t.Setenv("OVPN_EXTRA_ARGS", "--route-nopull --verb 3")

	cfg, err := load([]string{"-socks5-addr", "127.0.0.1:2080", "-kill-switch=true"}, io.Discard)
	if err != nil {
		t.Fatalf("load returned error: %v", err)
	}
	if cfg.OVPNConfig != "/env/client.ovpn" {
		t.Fatalf("unexpected OVPNConfig: %q", cfg.OVPNConfig)
	}
	if cfg.SOCKS5Addr != "127.0.0.1:2080" {
		t.Fatalf("flag did not override env SOCKS5Addr: %q", cfg.SOCKS5Addr)
	}
	if !cfg.KillSwitch {
		t.Fatal("flag did not override env KillSwitch")
	}
	if cfg.DialTimeout != 20*time.Second {
		t.Fatalf("unexpected DialTimeout: %v", cfg.DialTimeout)
	}
	wantDNS := []string{"1.1.1.1:53", "8.8.8.8:5353", "[2606:4700:4700::1111]:53"}
	if len(cfg.DNSServers) != len(wantDNS) {
		t.Fatalf("got DNS %v, want %v", cfg.DNSServers, wantDNS)
	}
	for i := range wantDNS {
		if cfg.DNSServers[i] != wantDNS[i] {
			t.Fatalf("DNS[%d]=%q, want %q", i, cfg.DNSServers[i], wantDNS[i])
		}
	}
	if len(cfg.OVPNExtraArgs) != 3 || cfg.OVPNExtraArgs[0] != "--route-nopull" || cfg.OVPNExtraArgs[1] != "--verb" || cfg.OVPNExtraArgs[2] != "3" {
		t.Fatalf("unexpected OVPNExtraArgs: %v", cfg.OVPNExtraArgs)
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "missing ovpn config without proxy-only",
			cfg: Config{
				OVPNBinary:  "openvpn",
				SOCKS5Addr:  ":1080",
				DialTimeout: time.Second,
			},
			wantErr: true,
		},
		{
			name: "proxy-only without ovpn config",
			cfg: Config{
				ProxyOnly:   true,
				SOCKS5Addr:  ":1080",
				DialTimeout: time.Second,
			},
			wantErr: false,
		},
		{
			name: "missing both proxy addresses",
			cfg: Config{
				ProxyOnly:   true,
				DialTimeout: time.Second,
			},
			wantErr: true,
		},
		{
			name: "partial proxy auth",
			cfg: Config{
				ProxyOnly:   true,
				SOCKS5Addr:  ":1080",
				ProxyUser:   "alice",
				DialTimeout: time.Second,
			},
			wantErr: true,
		},
		{
			name: "partial ovpn auth",
			cfg: Config{
				OVPNConfig:  "a.ovpn",
				OVPNBinary:  "openvpn",
				SOCKS5Addr:  ":1080",
				OVPNPass:    "secret",
				DialTimeout: time.Second,
			},
			wantErr: true,
		},
		{
			name: "invalid log level",
			cfg: Config{
				ProxyOnly:   true,
				SOCKS5Addr:  ":1080",
				DialTimeout: time.Second,
				LogLevel:    "trace",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
