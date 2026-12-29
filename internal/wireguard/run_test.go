//go:build linux

package wireguard

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
	"github.com/qdm12/gluetun/internal/testcapabilities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// teardownRecorder wraps a NetLinker to signal when the IPv4 rule is added, which is
// the last operation before the tunnel is ready, to record the teardown operations
// and whether the Wireguard link still existed when each IP rule was removed.
type teardownRecorder struct {
	NetLinker
	linkName string
	// ruleAdded is closed when the IPv4 rule is added.
	ruleAdded chan struct{}

	mutex      sync.Mutex
	operations []string
	// linkExistedOnRuleDel is true if the link still existed
	// when at least one IP rule was removed.
	linkExistedOnRuleDel bool
	// routesOnLinkDown are the routes left right after the link is set down.
	routesOnLinkDown []netlink.Route
}

func (r *teardownRecorder) LinkSetDown(linkIndex uint32) error {
	err := r.NetLinker.LinkSetDown(linkIndex)
	if err != nil {
		return err
	}
	routes, err := r.RouteList(netlink.FamilyV4)
	r.mutex.Lock()
	r.routesOnLinkDown = routes
	r.mutex.Unlock()
	return err
}

func (r *teardownRecorder) RuleAdd(rule netlink.Rule) error {
	err := r.NetLinker.RuleAdd(rule)
	if err != nil {
		return err
	} else if rule.Family == netlink.FamilyV4 {
		close(r.ruleAdded)
	}
	return nil
}

func (r *teardownRecorder) RuleDel(rule netlink.Rule) error {
	_, linkErr := r.LinkByName(r.linkName)
	r.mutex.Lock()
	r.operations = append(r.operations, "rule delete")
	if linkErr == nil {
		r.linkExistedOnRuleDel = true
	}
	r.mutex.Unlock()
	return r.NetLinker.RuleDel(rule)
}

func (r *teardownRecorder) LinkDel(linkIndex uint32) error {
	r.mutex.Lock()
	r.operations = append(r.operations, "link delete")
	r.mutex.Unlock()
	return r.NetLinker.LinkDel(linkIndex)
}

func Test_Wireguard_Run(t *testing.T) {
	t.Parallel()

	testcapabilities.SkipWithoutNetAdmin(t)

	testCases := map[string]struct {
		implementation string
		needsKernel    bool
		needsTun       bool
		// readyIgnored is true if nothing receives from the ready channel,
		// as when the VPN loop is stopping.
		readyIgnored bool
		firewallMark uint32
		rulePriority uint32
		address      netip.Prefix
	}{
		"userspace": {
			implementation: "userspace",
			needsTun:       true,
			firewallMark:   61001,
			rulePriority:   10001,
			address:        netip.MustParsePrefix("10.211.0.2/32"),
		},
		"kernelspace": {
			implementation: "kernelspace",
			needsKernel:    true,
			firewallMark:   61002,
			rulePriority:   10002,
			address:        netip.MustParsePrefix("10.212.0.2/32"),
		},
		"canceled_with_ready_ignored": {
			implementation: "userspace",
			needsTun:       true,
			readyIgnored:   true,
			firewallMark:   61003,
			rulePriority:   10003,
			address:        netip.MustParsePrefix("10.213.0.2/32"),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if testCase.needsTun {
				testcapabilities.SkipWithoutTun(t)
			}

			if testCase.needsKernel {
				testcapabilities.SkipWithoutWireguard(t)
			}

			netlinker := netlink.New(&noopDebugLogger{})
			linkName := makeLinkName()
			recorder := &teardownRecorder{
				NetLinker: netlinker,
				linkName:  linkName,
				ruleAdded: make(chan struct{}),
			}

			privateKey, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)
			peerKey, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)

			settings := Settings{
				InterfaceName: linkName,
				PrivateKey:    privateKey.String(),
				PublicKey:     peerKey.PublicKey().String(),
				Endpoint:      netip.MustParseAddrPort("127.0.0.1:51820"),
				Addresses:     []netip.Prefix{testCase.address},
				// Documentation range so the test does not affect other traffic.
				AllowedIPs:     []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
				FirewallMark:   testCase.firewallMark,
				RulePriority:   testCase.rulePriority,
				MTU:            device.DefaultMTU,
				IPv6:           new(false),
				Implementation: testCase.implementation,
				GSO:            new(false),
			}
			wireguard := &Wireguard{
				logger:   &noopDebugLogger{},
				settings: settings,
				netlink:  recorder,
			}

			ctx, cancel := context.WithCancel(t.Context())
			waitError := make(chan error)
			ready := make(chan struct{})
			go wireguard.Run(ctx, waitError, ready)

			setupDone := ready
			if testCase.readyIgnored {
				setupDone = recorder.ruleAdded
			}
			select {
			case <-setupDone:
			case err := <-waitError:
				cancel()
				t.Fatalf("setting up Wireguard: %s", err)
			}

			cancel()
			err = <-waitError
			require.ErrorIs(t, err, context.Canceled)

			recorder.mutex.Lock()
			defer recorder.mutex.Unlock()
			assert.Equal(t, []string{"link delete", "rule delete"}, recorder.operations)
			assert.False(t, recorder.linkExistedOnRuleDel,
				"IP rule removed while the Wireguard link still existed, "+
					"which lets tunnel traffic leak out of the default route")

			var routeTypesOnLinkDown []uint8
			for _, route := range recorder.routesOnLinkDown {
				if route.Table == testCase.firewallMark {
					assert.Equal(t, settings.AllowedIPs[0], route.Dst)
					routeTypesOnLinkDown = append(routeTypesOnLinkDown, route.Type)
				}
			}
			assert.Equal(t, []uint8{netlink.RouteTypeUnreachable}, routeTypesOnLinkDown,
				"tunnel traffic leaks out of the default route once the link is down")

			routes, err := netlinker.RouteList(netlink.FamilyV4)
			require.NoError(t, err)
			for _, route := range routes {
				assert.NotEqual(t, testCase.firewallMark, route.Table,
					"routes of the Wireguard table should be removed")
			}

			_, err = netlinker.LinkByName(linkName)
			assert.ErrorContains(t, err, "link not found", "Wireguard link should be deleted")
			rules, err := netlinker.RuleList(netlink.FamilyV4)
			require.NoError(t, err)
			for _, rule := range rules {
				assert.NotEqual(t, testCase.firewallMark, rule.Table,
					"IP rule for the Wireguard table should be removed")
			}
		})
	}
}
