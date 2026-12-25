package natpmp

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindToInterface returns a function to bind a socket to the network interface
// given before it is connected. The routing rules for the outbound subnets have
// priority over the ones for the VPN, so without it requests to a gateway which
// is in one of these subnets leave through the default interface.
func bindToInterface(interfaceName string) func(network, address string, connection syscall.RawConn) error {
	return func(_, _ string, connection syscall.RawConn) error {
		var bindErr error
		err := connection.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), interfaceName)
		})
		if err != nil {
			return fmt.Errorf("controlling socket: %w", err)
		}

		// Kernels before 5.7 require the NET_RAW capability to do this. Leave the
		// socket unbound if it is missing, since the routing rules are enough as
		// long as the gateway is not in an outbound subnet.
		if bindErr != nil && !errors.Is(bindErr, unix.EPERM) {
			return fmt.Errorf("binding socket to interface %s: %w", interfaceName, bindErr)
		}
		return nil
	}
}
