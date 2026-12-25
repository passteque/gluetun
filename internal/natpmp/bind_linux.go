package natpmp

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindToInterface binds a socket to the network interface given, and has to be
// called before the socket is connected. The routing rules for the outbound
// subnets have priority over the ones for the VPN, so without it requests to a
// gateway which is in one of these subnets leave through the default interface.
// It returns an error wrapping [errInterfaceBind] if the binding fails, for
// example because kernels before 5.7 require the NET_RAW capability to do this.
func bindToInterface(connection syscall.RawConn, interfaceName string) error {
	var bindErr error
	err := connection.Control(func(fd uintptr) {
		bindErr = unix.BindToDevice(int(fd), interfaceName)
	})
	if err != nil {
		return fmt.Errorf("controlling socket: %w", err)
	}
	if bindErr != nil {
		return fmt.Errorf("%w: %w", errInterfaceBind, bindErr)
	}
	return nil
}
