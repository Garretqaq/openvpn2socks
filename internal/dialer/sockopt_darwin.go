//go:build darwin

package dialer

import (
	"fmt"
	"net"
	"syscall"
)

func bindControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifaceName == "" {
			return nil
		}
		iface, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return fmt.Errorf("lookup interface %q: %w", ifaceName, err)
		}

		isV6 := isIPv6Socket(network, address)
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if isV6 {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, iface.Index)
			} else {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
			}
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("bind interface %s (idx=%d): %w", ifaceName, iface.Index, sockErr)
		}
		return nil
	}
}

func isIPv6Socket(network, address string) bool {
	switch network {
	case "tcp6", "udp6":
		return true
	case "tcp4", "udp4":
		return false
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.To4() == nil
		}
	}
	return false
}
