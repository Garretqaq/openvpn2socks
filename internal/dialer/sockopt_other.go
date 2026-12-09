//go:build !linux && !darwin

package dialer

import (
	"fmt"
	"runtime"
	"syscall"
)

func bindControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifaceName == "" {
			return nil
		}
		return fmt.Errorf("interface binding (%s) is not supported on %s", ifaceName, runtime.GOOS)
	}
}
