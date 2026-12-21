package vpn

import (
	"context"
	"net"
)

type dialer interface {
	DialContext(ctx context.Context, network, address string) (conn net.Conn, err error)
}
