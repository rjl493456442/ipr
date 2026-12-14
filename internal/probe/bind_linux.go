package probe

import (
	"context"
	"net"
	"syscall"
)

func dialOnInterface(ctx context.Context, network, address, iface string) (net.Conn, error) {
	dialer := net.Dialer{
		Control: func(_, _ string, raw syscall.RawConn) error {
			var socketErr error
			if err := raw.Control(func(fd uintptr) {
				socketErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface+"\x00")
			}); err != nil {
				return &interfaceBindError{iface, err}
			}
			if socketErr != nil {
				return &interfaceBindError{iface, socketErr}
			}
			return nil
		},
	}
	return dialer.DialContext(ctx, network, address)
}
