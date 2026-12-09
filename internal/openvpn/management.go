package openvpn

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// Status represents the current OpenVPN connection and tunnel state.
type Status struct {
	State       string    `json:"state"`
	Description string    `json:"description,omitempty"`
	LocalIP     string    `json:"local_ip,omitempty"`
	LocalIPv6   string    `json:"local_ipv6,omitempty"`
	RemoteIP    string    `json:"remote_ip,omitempty"`
	RemotePort  string    `json:"remote_port,omitempty"`
	Interface   string    `json:"interface,omitempty"`
	PushedDNS   []string  `json:"pushed_dns,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// IsConnected reports whether the OpenVPN tunnel is up and ready to carry traffic.
func (s Status) IsConnected() bool {
	return s.State == "CONNECTED" && (s.Description == "" || s.Description == "SUCCESS")
}

// Clone returns a copy of Status with an independent PushedDNS slice.
func (s Status) Clone() Status {
	out := s
	if len(s.PushedDNS) > 0 {
		out.PushedDNS = append([]string(nil), s.PushedDNS...)
	}
	return out
}

// ParseStateLine parses either a real-time ">STATE:<ts>,<state>,..." line
// or a polled "<ts>,<state>,..." response line from OpenVPN's management interface.
func ParseStateLine(line string) (Status, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return Status{}, false
	}
	trimmed = strings.TrimPrefix(trimmed, ">STATE:")

	parts := strings.Split(trimmed, ",")
	if len(parts) < 2 {
		return Status{}, false
	}

	ts, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return Status{}, false
	}

	state := strings.TrimSpace(parts[1])
	if state == "" {
		return Status{}, false
	}

	updatedAt := time.Now().UTC()
	if ts > 0 {
		updatedAt = time.Unix(ts, 0).UTC()
	}

	st := Status{
		State:     state,
		UpdatedAt: updatedAt,
	}
	if len(parts) > 2 {
		st.Description = strings.TrimSpace(parts[2])
	}
	if len(parts) > 3 {
		st.LocalIP = strings.TrimSpace(parts[3])
	}
	if len(parts) > 4 {
		st.RemoteIP = strings.TrimSpace(parts[4])
	}
	if len(parts) > 5 {
		st.RemotePort = strings.TrimSpace(parts[5])
	}
	if len(parts) > 8 {
		st.LocalIPv6 = strings.TrimSpace(parts[8])
	}

	return st, true
}

// ParsePushedDNS extracts valid IP addresses from "dhcp-option DNS <ip>" entries
// inside OpenVPN control/push log lines.
func ParsePushedDNS(logLine string) []string {
	if logLine == "" {
		return nil
	}

	var result []string
	seen := make(map[string]struct{})
	lower := strings.ToLower(logLine)
	offset := 0

	for {
		idx := strings.Index(lower[offset:], "dhcp-option")
		if idx < 0 {
			break
		}
		pos := offset + idx + len("dhcp-option")
		rest := logLine[pos:]

		// Skip whitespace between dhcp-option and DNS.
		restTrim := strings.TrimLeft(rest, " \t")
		if len(restTrim) < 4 || !strings.EqualFold(restTrim[:3], "dns") {
			offset = pos
			continue
		}
		afterDNS := restTrim[3:]
		if afterDNS == "" || (afterDNS[0] != ' ' && afterDNS[0] != '\t') {
			offset = pos
			continue
		}
		afterDNS = strings.TrimLeft(afterDNS, " \t")
		end := strings.IndexAny(afterDNS, ",;'\"\r\n \t")
		token := afterDNS
		if end >= 0 {
			token = afterDNS[:end]
		}
		if ip := net.ParseIP(token); ip != nil {
			norm := ip.String()
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				result = append(result, norm)
			}
		}
		offset = pos
	}

	return result
}

// FindInterfaceByIP looks up the OS network interface owning ipStr.
func FindInterfaceByIP(ipStr string) string {
	target := net.ParseIP(strings.TrimSpace(ipStr))
	if target == nil {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(target) {
				return iface.Name
			}
		}
	}
	return ""
}
