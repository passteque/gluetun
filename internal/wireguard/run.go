package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/qdm12/gluetun/internal/cleanup"
	"github.com/qdm12/gluetun/internal/netlink"
	gtun "github.com/qdm12/gluetun/internal/tun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl"
)

// Run runs the wireguard interface and waits until the context is done, then it cleans up the
// interface and returns any error that occurred during setup or waiting. It sends an error to
// waitError if any error occurs during setup or waiting, otherwise it sends nil when the context
// is done. It sends a signal to ready when the setup is complete and the interface is ready to use,
// unless the context is done.
// See https://git.zx2c4.com/wireguard-go/tree/main.go
func (w *Wireguard) Run(ctx context.Context, waitError chan<- error, ready chan<- struct{}) {
	kernelSupported, err := w.netlink.IsWireguardSupported()
	if err != nil {
		waitError <- fmt.Errorf("detecting wireguard kernel support: %w", err)
		return
	}

	setupFunction := setupUserSpace
	userspace := false
	switch w.settings.Implementation {
	case "auto":
		if !kernelSupported {
			w.logger.Info("Using userspace implementation since Kernel support does not exist")
			userspace = true
			break
		}
		w.logger.Info("Using available kernelspace implementation")
		setupFunction = setupKernelSpace
	case "userspace":
		userspace = true
	case "kernelspace":
		if !kernelSupported {
			waitError <- errors.New("kernel does not support Wireguard")
			return
		}
		setupFunction = setupKernelSpace
	default:
		panic(fmt.Sprintf("unknown implementation %q", w.settings.Implementation))
	}

	if userspace {
		err = gtun.Setup()
		if err != nil {
			waitError <- fmt.Errorf("setting up userspace tun device: %w", err)
			return
		}
	}

	setup := func(ctx context.Context, cleanups *cleanup.Cleanups) (
		linkIndex uint32, waitAndCleanup, postConfigure func() error, err error,
	) {
		linkIndex, waitAndCleanup, err = setupFunction(ctx,
			w.settings.InterfaceName, w.netlink, w.settings.MTU,
			*w.settings.GSO, cleanups, w.logger)
		return linkIndex, waitAndCleanup, nil, err
	}

	Run(ctx, waitError, ready, setup, w.settings, w.netlink, w.logger)
}

func Run(ctx context.Context, waitError chan<- error, ready chan<- struct{},
	setup func(ctx context.Context, cleanups *cleanup.Cleanups) (
		linkIndex uint32, waitAndCleanup, postConfigure func() error, err error),
	settings Settings, netlinker NetLinker, logger Logger,
) {
	client, err := wgctrl.New()
	if err != nil {
		waitError <- fmt.Errorf("opening wgctrl: %w", err)
		return
	}

	var cleanups cleanup.Cleanups
	cleanups.Add("closing controller client", 1, client.Close)

	defer cleanups.Cleanup(logger)

	linkIndex, waitAndCleanup, postConfigure, err := setup(ctx, &cleanups)
	if err != nil {
		waitError <- err
		return
	}

	err = AddAddresses(linkIndex, settings.Addresses, *settings.IPv6, netlinker)
	if err != nil {
		waitError <- fmt.Errorf("adding addresses to interface: %w", err)
		return
	}

	logger.Info("Connecting to " + settings.Endpoint.String())
	err = ConfigureDevice(client, settings)
	if err != nil {
		waitError <- fmt.Errorf("configuring interface: %w", err)
		return
	}
	if postConfigure != nil {
		err = postConfigure()
		if err != nil {
			waitError <- fmt.Errorf("applying post-configuration: %w", err)
			return
		}
	}

	err = netlinker.LinkSetUp(linkIndex)
	if err != nil {
		waitError <- fmt.Errorf("setting the interface UP: %w", err)
		return
	}
	cleanups.Add("shutting down link", 4, func() error {
		return netlinker.LinkSetDown(linkIndex)
	})

	err = AddRoutes(linkIndex, settings.AllowedIPs, settings.FirewallMark,
		netlinker, logger)
	if err != nil {
		waitError <- fmt.Errorf("adding routes for interface: %w", err)
		return
	}

	err = addUnreachableRoutes(settings.AllowedIPs, settings.FirewallMark,
		netlinker, &cleanups)
	if err != nil {
		waitError <- fmt.Errorf("adding unreachable routes: %w", err)
		return
	}

	// The IP rules must be removed after the link is deleted
	// together with its addresses. Otherwise, once a rule is removed,
	// packets of connections established through the tunnel would be
	// routed out of the default route interface, with the tunnel
	// address as source, and leak outside the VPN, since the firewall
	// accepts established connections.
	const ruleCleanupOrder = 8

	if *settings.IPv6 {
		// requires net.ipv6.conf.all.disable_ipv6=0
		ruleCleanup6, err := AddRule(settings.RulePriority,
			settings.FirewallMark, netlink.FamilyV6,
			netlinker, logger)
		if err != nil {
			waitError <- fmt.Errorf("adding IPv6 rule: %w", err)
			return
		}
		cleanups.Add("removing IPv6 rule", ruleCleanupOrder, ruleCleanup6)
	}

	ruleCleanup, err := AddRule(settings.RulePriority,
		settings.FirewallMark, netlink.FamilyV4,
		netlinker, logger)
	if err != nil {
		waitError <- fmt.Errorf("adding IPv4 rule: %w", err)
		return
	}

	cleanups.Add("removing IPv4 rule", ruleCleanupOrder, ruleCleanup)

	select {
	case ready <- struct{}{}:
	case <-ctx.Done():
		// The VPN loop no longer receives from ready when it is stopping.
	}

	waitError <- waitAndCleanup()
}

func setupKernelSpace(ctx context.Context,
	interfaceName string, netLinker NetLinker, mtu uint32,
	_ bool, cleanups *cleanup.Cleanups, logger Logger) (
	linkIndex uint32, waitAndCleanup func() error, err error,
) {
	links, err := netLinker.LinkList()
	if err != nil {
		return 0, nil, fmt.Errorf("listing links: %w", err)
	}

	// Cleanup any previous Wireguard interface with the same name
	// See https://github.com/qdm12/gluetun/issues/1669
	for _, link := range links {
		if link.VirtualType == "wireguard" && link.Name == interfaceName {
			err = netLinker.LinkDel(link.Index)
			if err != nil {
				return 0, nil, fmt.Errorf("deleting previous Wireguard link %s: %w",
					interfaceName, err)
			}
		}
	}

	link := netlink.Link{
		VirtualType: "wireguard",
		Name:        interfaceName,
		MTU:         mtu,
	}
	linkIndex, err = netLinker.LinkAdd(link)
	if err != nil {
		return 0, nil, fmt.Errorf("adding link: %w", err)
	}
	cleanups.Add("deleting link", 5, func() error {
		return netLinker.LinkDel(linkIndex)
	})

	waitAndCleanup = func() error {
		<-ctx.Done()
		cleanups.Cleanup(logger)
		return ctx.Err()
	}

	return linkIndex, waitAndCleanup, nil
}

func setupUserSpace(ctx context.Context,
	interfaceName string, netLinker NetLinker, mtu uint32,
	gso bool, cleanups *cleanup.Cleanups, logger Logger) (
	linkIndex uint32, waitAndCleanup func() error, err error,
) {
	tun, err := createTUN(interfaceName, int(mtu), gso)
	if err != nil {
		return 0, nil, fmt.Errorf("creating TUN device: %w", err)
	}

	cleanups.Add("closing TUN device", 7, tun.Close)

	tunName, err := tun.Name()
	if err != nil {
		return 0, nil, fmt.Errorf("getting created TUN device name: %w", err)
	} else if tunName != interfaceName {
		return 0, nil, fmt.Errorf("TUN device name is mismatching: expected %q and got %q", interfaceName, tunName)
	}

	link, err := netLinker.LinkByName(interfaceName)
	if err != nil {
		return 0, nil, fmt.Errorf("finding link %s: %w", interfaceName, err)
	}
	cleanups.Add("deleting link", 5, func() error {
		return netLinker.LinkDel(link.Index)
	})

	bind := conn.NewDefaultBind()

	cleanups.Add("closing bind", 7, bind.Close)

	deviceLogger := makeDeviceLogger(logger, gso)
	device := device.NewDevice(tun, bind, deviceLogger)

	cleanups.Add("closing Wireguard device", 6, func() error {
		device.Close()
		return nil
	})

	uapiFile, err := UAPIOpen(interfaceName)
	if err != nil {
		return 0, nil, fmt.Errorf("opening UAPI socket: %w", err)
	}

	cleanups.Add("closing UAPI file", 3, uapiFile.Close)

	uapiListener, err := UAPIListen(interfaceName, uapiFile)
	if err != nil {
		return 0, nil, fmt.Errorf("listening on UAPI socket: %w", err)
	}

	cleanups.Add("closing UAPI listener", 2, uapiListener.Close)

	// acceptAndHandle exits when uapiListener is closed
	uapiAcceptErrorCh := make(chan error)
	go acceptAndHandle(uapiListener, device, uapiAcceptErrorCh)
	waitAndCleanup = func() error {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case err = <-uapiAcceptErrorCh:
			close(uapiAcceptErrorCh)
		case <-device.Wait():
			err = errors.New("device waited for")
		}

		cleanups.Cleanup(logger)

		<-uapiAcceptErrorCh // wait for acceptAndHandle to exit

		return err
	}

	return link.Index, waitAndCleanup, nil
}

func acceptAndHandle(uapi net.Listener, device *device.Device,
	uapiAcceptErrorCh chan<- error,
) {
	for { // stopped by uapiFile.Close()
		conn, err := uapi.Accept()
		if err != nil {
			uapiAcceptErrorCh <- err
			return
		}
		go device.IpcHandle(conn)
	}
}
