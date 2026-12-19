package testcapabilities

import (
	"errors"
	"syscall"
	"testing"

	"github.com/jsimonetti/rtnetlink"
	"golang.org/x/sys/unix"
)

// SkipWithoutNetAdmin skips the test when the process running it cannot
// change the network configuration, which requires the CAP_NET_ADMIN
// capability: as a regular user, or in a container started without it, for
// example with cap_drop: ALL.
//
// The capability is detected by asking the kernel to create an interface.
// Both the kind and the name are invalid on purpose, so no interface is ever
// created: the kernel checks the capability before resolving them, and
// answers with EPERM when the process does not have the capability, and with
// another errno when it has it.
func SkipWithoutNetAdmin(t *testing.T) {
	t.Helper()

	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		t.Skipf("skipping test: dialing the netlink socket of the capability probe: %s", err)
		return
	}
	defer func() {
		err := conn.Close()
		if err != nil {
			t.Logf("closing the netlink socket of the capability probe: %s", err)
		}
	}()

	message := &rtnetlink.LinkMessage{
		Type: unix.ARPHRD_NONE,
		Attributes: &rtnetlink.LinkAttributes{
			// An interface name cannot exceed 15 characters, and no link
			// kind of this name exists.
			Name: "the name of an interface cannot exceed 15 characters",
			Info: &rtnetlink.LinkInfo{Kind: "testcapabilitiesdoesnotexist"},
		},
	}
	err = conn.Link.New(message)
	if isPermissionDenied(err) {
		t.Skipf("skipping test: changing the network configuration requires the "+
			"CAP_NET_ADMIN capability, which the process does not have: %s", err)
	}
}

// SkipWithoutTun skips the test when the process running it cannot create a
// TUN device: the /dev/net/tun file must be accessible, and the CAP_NET_ADMIN
// capability is needed to attach an interface to it, as in a container
// started without it, for example with cap_drop: ALL.
//
// The interface name has no %d placeholder, since naming an interface
// explicitly is what the code under test does, and the kernel refuses it
// without the capability. On success the created interface only exists until
// the file descriptor is closed, since it is not made persistent.
func SkipWithoutTun(t *testing.T) {
	t.Helper()

	const path = "/dev/net/tun"
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("skipping test: opening %s: %s", path, err)
		return
	}
	defer func() {
		err := unix.Close(fd)
		if err != nil {
			t.Logf("closing the TUN file of the capability probe: %s", err)
		}
	}()

	ifr, err := unix.NewIfreq("tunprobe0")
	if err != nil {
		t.Skipf("skipping test: creating the interface request of the capability probe: %s", err)
		return
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	if isPermissionDenied(err) {
		t.Skipf("skipping test: creating a TUN device requires the CAP_NET_ADMIN capability, "+
			"which the process does not have: %s", err)
	}
}

func isPermissionDenied(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}
