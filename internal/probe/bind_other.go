//go:build !linux

package probe

import (
	"context"
	"errors"
	"net"
)

func dialOnInterface(_ context.Context, _, _, iface string) (net.Conn, error) {
	return nil, &interfaceBindError{iface, errors.New("direct interface binding requires Linux")}
}
