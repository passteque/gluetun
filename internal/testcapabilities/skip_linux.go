package testcapabilities

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/genetlink"
	"github.com/qdm12/gluetun/internal/mod"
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

// SkipWithoutWireguard skips the test when the kernel does not support Wireguard.
// It tries loading the wireguard kernel module if the kernel does not expose the
// wireguard netlink family, since some systems do not load it after a boot.
//
// It does not use the netlink package to do so, since the tests of that package
// use this package.
func SkipWithoutWireguard(t *testing.T) {
	t.Helper()

	err := findWireguardFamily()
	switch {
	case err == nil:
		return
	case !errors.Is(err, os.ErrNotExist):
		t.Skipf("skipping test: checking the kernel supports Wireguard: %s", err)
	}

	err = mod.Probe("wireguard")
	if err != nil {
		t.Skipf("skipping test: loading the wireguard kernel module: %s", err)
	}

	err = findWireguardFamily()
	if err != nil {
		t.Skipf("skipping test: kernel does not support Wireguard: %s", err)
	}
}

func findWireguardFamily() error {
	conn, err := genetlink.Dial(nil)
	if err != nil {
		return fmt.Errorf("dialing generic netlink: %w", err)
	}
	defer conn.Close()

	_, err = conn.GetFamily("wireguard")
	if err != nil {
		return fmt.Errorf("getting wireguard family: %w", err)
	}
	return nil
}

// SkipWithoutRawSockets skips the test when the process running it cannot create a
// raw socket, which requires the CAP_NET_RAW capability: as a regular user, or in a
// container started without it, for example with cap_drop: ALL.
//
// The capability is detected by creating a raw TCP socket, the very socket the
// skipped tests use. Tests sending their packets to the loopback interface need
// nothing more than this capability; tests sending them to a distant destination
// need a network path able to carry them, and call SkipWithoutRawNetworking
// instead.
func SkipWithoutRawSockets(t *testing.T) {
	t.Helper()

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP)
	switch {
	case errors.Is(err, unix.EPERM):
		t.Skip("skipping test: creating a raw socket requires the CAP_NET_RAW capability, " +
			"which the process does not have")
	case err != nil:
		t.Skipf("skipping test: creating a raw socket: %s", err)
	}
	err = unix.Close(fd)
	if err != nil {
		t.Logf("closing the raw socket of the capability probe: %s", err)
	}
}

// SkipWithoutRawNetworking skips the test when the environment cannot carry the raw
// IP packets path MTU discovery is made of. There are two distinct reasons: the
// CAP_NET_RAW capability is missing, as in a container started without it, and the
// network path is not an Ethernet one - the tap device of a userspace network stack,
// pasta or slirp4netns, advertises an MTU far above an Ethernet frame, and it relays
// the packets of the connections it knows about while silently dropping the
// handcrafted data-bearing packets of an MTU test.
//
// The capability is checked by SkipWithoutRawSockets. No program can tell a
// userspace stack from a driver, but no real Ethernet link advertises more than
// 1500 bytes, so the path is detected by reading the MTU of the link of the default
// routes.
func SkipWithoutRawNetworking(t *testing.T) {
	t.Helper()

	SkipWithoutRawSockets(t)

	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		t.Skipf("skipping test: dialing the netlink socket of the MTU probe: %s", err)
		return
	}
	defer func() {
		err := conn.Close()
		if err != nil {
			t.Logf("closing the netlink socket of the MTU probe: %s", err)
		}
	}()

	mtu, err := defaultRouteMTU(conn)
	if err != nil {
		t.Skipf("skipping test: finding the MTU of the default route: %s", err)
	}
	// The MTU of the largest Ethernet frame, what no real Ethernet link exceeds.
	const maxEthernetMTU = 1500
	if mtu > maxEthernetMTU {
		t.Skipf("skipping test: the link of the default route has an MTU of %d, above the "+
			"maximum Ethernet frame size of %d: raw packets are not routed by a userspace "+
			"network stack (pasta, slirp4netns)", mtu, maxEthernetMTU)
	}
}

// defaultRouteMTU returns the highest MTU amongst the links of the default routes,
// of both address families.
func defaultRouteMTU(conn *rtnetlink.Conn) (mtu uint32, err error) {
	routes, err := conn.Route.List()
	if err != nil {
		return 0, fmt.Errorf("listing routes: %w", err)
	}

	indexes := make(map[uint32]struct{}, len(routes))
	for _, route := range routes {
		switch route.Family {
		case unix.AF_INET, unix.AF_INET6:
		default:
			continue
		}
		if route.DstLength != 0 || route.Table != unix.RT_TABLE_MAIN {
			continue // not a default route of the main routing table
		}
		if route.Attributes.OutIface == 0 {
			continue // route with no outgoing interface, an unreachable one
		}
		indexes[route.Attributes.OutIface] = struct{}{}
	}
	if len(indexes) == 0 {
		return 0, errors.New("no default route found")
	}

	links, err := conn.Link.List()
	if err != nil {
		return 0, fmt.Errorf("listing links: %w", err)
	}
	for _, link := range links {
		if _, found := indexes[link.Index]; !found {
			continue
		}
		if link.Attributes != nil && link.Attributes.MTU > mtu {
			mtu = link.Attributes.MTU
		}
	}
	if mtu == 0 {
		return 0, errors.New("no link found for the default routes")
	}
	return mtu, nil
}

func isPermissionDenied(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}
