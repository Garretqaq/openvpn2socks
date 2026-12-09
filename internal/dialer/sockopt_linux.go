//go:build linux

package dialer

import (
	"fmt"
	"syscall"
)

func bindControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifaceName == "" {
			return nil
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifaceName)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("SO_BINDTODEVICE(%s): %w", ifaceName, sockErr)
		}
		return nil
	}
}
