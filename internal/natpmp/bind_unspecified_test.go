//go:build !linux

package natpmp

import (
	"net"
	"testing"
)

// assertBoundInterface checks nothing, a socket cannot be bound to a network
// interface on this platform.
func assertBoundInterface(t *testing.T, _ *net.UDPConn, _ string) {
	t.Helper()
}
