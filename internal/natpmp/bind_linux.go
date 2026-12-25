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
// Kernels before 5.7 require the NET_RAW capability to do this.
func bindToInterface(rawConnection syscall.RawConn, interfaceName string) (err error) {
	var bindErr error
	err = rawConnection.Control(func(fd uintptr) {
		bindErr = unix.BindToDevice(int(fd), interfaceName)
	})
	if err != nil {
		return fmt.Errorf("controlling socket: %w", err)
	}
	if bindErr != nil {
		return fmt.Errorf("setting SO_BINDTODEVICE socket option: %w", bindErr)
	}
	return nil
}
