package natpmp

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_NewPortForwarder(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	logger := NewMockLogger(ctrl)

	portForwarder := NewPortForwarder("hint")

	assert.Equal(t, "hint", portForwarder.connectionFailedHint)
	client := portForwarder.newClient("tun0", logger)
	assert.Equal(t, New("tun0", logger), client)
}

func Test_PortForwarder_PortForward(t *testing.T) {
	t.Parallel()

	errNoAnswer := &connectionFailedError{failedAttempts: "read udp: i/o timeout (try 1)"}
	errUnauthorized := errors.New("result code: not authorized")
	errResources := errors.New("result code: out of resources")

	testCases := map[string]struct {
		makePortForwarder func(ctx context.Context, ctrl *gomock.Controller) (
			portForwarder *PortForwarder, objects utils.PortForwardObjects)
		expectedPorts map[uint16]uint16
		expectedState forwardingState
		errTarget     error
		errMessage    string
	}{
		"no_port_wanted": {
			makePortForwarder: func(_ context.Context, _ *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				// No client factory, so that creating a client fails the test, as none is expected.
				// The port forwarded before is forgotten, so that it is no longer refreshed.
				portForwarder = &PortForwarder{
					state: forwardingState{
						ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
						grantedLifetime: time.Minute,
					},
				}
				objects = utils.PortForwardObjects{Gateway: gateway}
				return portForwarder, objects
			},
		},
		"gateway_not_answering": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).Return(time.Duration(0), netip.Addr{}, errNoAnswer)
				client.EXPECT().Close().Return(nil)
				portForwarder = &PortForwarder{
					newClient:            func(string, Logger) gatewayClient { return client },
					connectionFailedHint: "check NAT-PMP is enabled for your connection",
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			errTarget: errNoAnswer,
			errMessage: "connection failed: failed attempts: read udp: i/o timeout (try 1) - " +
				"check NAT-PMP is enabled for your connection",
		},
		"gateway_not_answering_without_hint": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).Return(time.Duration(0), netip.Addr{}, errNoAnswer)
				client.EXPECT().Close().Return(nil)
				// Same as gateway_not_answering, without a hint to add.
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			errTarget:  errNoAnswer,
			errMessage: "getting external IPv4 address: connection failed: failed attempts: read udp: i/o timeout (try 1)",
		},
		"gateway_error": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).Return(time.Duration(0), netip.Addr{}, errUnauthorized)
				client.EXPECT().Close().Return(nil)
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			errTarget:  errUnauthorized,
			errMessage: "getting external IPv4 address",
		},
		"tcp_mapping_error": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(0), uint16(0), time.Duration(0), errResources)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				portForwarder = &PortForwarder{
					newClient: func(vpnInterface string, clientLogger Logger) gatewayClient {
						assert.Equal(ctrl.T, "tun0", vpnInterface)
						assert.Equal(ctrl.T, logger, clientLogger)
						return client
					},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, Interface: "tun0", PortsCount: 1}
				return portForwarder, objects
			},
			errTarget:  errResources,
			errMessage: "adding TCP port mapping",
		},
		"udp_mapping_error": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(0), uint16(0), time.Duration(0), errResources)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			errTarget:  errResources,
			errMessage: "adding UDP port mapping",
		},
		"new_mappings": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 40000},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: time.Minute,
			},
		},
		"two_ports": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(40000), 30*time.Second, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(40000), 30*time.Second, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56790), uint16(0), time.Minute).
						Return(time.Duration(0), uint16(56790), uint16(40001), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56790), uint16(40001), time.Minute).
						Return(time.Duration(0), uint16(56790), uint16(40001), time.Minute, nil),
				)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				logger.EXPECT().Debug("assigned TCP port lifetime 30s differs from requested lifetime 1m0s")
				logger.EXPECT().Debug("assigned UDP port lifetime 30s differs from requested lifetime 1m0s")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 2}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 40000, 56790: 40001},
			expectedState: forwardingState{ports: []forwardedPort{
				{internalPort: 56789, publicPort: 40000},
				{internalPort: 56790, publicPort: 40001},
			}, grantedLifetime: 30 * time.Second},
		},
		"second_port_tcp_mapping_error": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56790), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(0), uint16(0), time.Duration(0), errResources)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				// The state of a port forwarded before is forgotten, as for any error.
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
					state: forwardingState{
						ports:           []forwardedPort{{internalPort: 56789, publicPort: 39000}},
						grantedLifetime: time.Minute,
					},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 2}
				return portForwarder, objects
			},
			errTarget:  errResources,
			errMessage: "adding TCP port mapping 2/2",
		},
		"second_port_udp_held": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56790), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56790), uint16(40001), time.Minute, nil)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56790), uint16(40001), time.Minute).
						Return(time.Duration(0), uint16(56790), uint16(50000), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56790), uint16(0), time.Duration(0)).
						Return(time.Duration(0), uint16(56790), uint16(0), time.Duration(0), nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56790), uint16(40001), time.Minute).
						Return(time.Duration(0), uint16(56790), uint16(50001), time.Minute, nil),
				)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				logger.EXPECT().Warn("external port 40001 is not forwarded over UDP, " +
					"keeping it for TCP and retrying UDP at each refresh")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 2}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 40000, 56790: 40001},
			expectedState: forwardingState{ports: []forwardedPort{
				{internalPort: 56789, publicPort: 40000},
				{internalPort: 56790, publicPort: 40001, udpWarned: true},
			}, grantedLifetime: time.Minute},
		},
		"public_port_equal_to_internal_port": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(56789), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(56789), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(56789), time.Minute, nil)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 56789},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 56789}},
				grantedLifetime: time.Minute,
			},
		},
		"shortest_lifetime_kept": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), 2*time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), 30*time.Second, nil)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				logger.EXPECT().Debug("assigned TCP port lifetime 2m0s differs from requested lifetime 1m0s")
				logger.EXPECT().Debug("assigned UDP port lifetime 30s differs from requested lifetime 1m0s")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 40000},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: 30 * time.Second,
			},
		},
		"udp_mapping_moved_to_the_tcp_port": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50000), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(0), time.Duration(0)).
						Return(time.Duration(0), uint16(56789), uint16(0), time.Duration(0), nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil),
				)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				portForwarder = &PortForwarder{
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 40000},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: time.Minute,
			},
		},
		"udp_port_held": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().ExternalAddress(ctx, gateway).
					Return(time.Duration(0), netip.AddrFrom4([4]byte{198, 51, 100, 1}), nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(0), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50000), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(0), time.Duration(0)).
						Return(time.Duration(0), uint16(56789), uint16(0), time.Duration(0), nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50001), time.Minute, nil),
				)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("gateway external IPv4 address is 198.51.100.1")
				logger.EXPECT().Warn("external port 40000 is not forwarded over UDP, " +
					"keeping it for TCP and retrying UDP at each refresh")
				portForwarder = &PortForwarder{
					// What a previous public port left behind is forgotten.
					state: forwardingState{
						ports:           []forwardedPort{{internalPort: 56789, publicPort: 39000, udpWarned: true}},
						grantedLifetime: 2 * time.Minute,
					},
					newClient: func(string, Logger) gatewayClient { return client },
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, objects
			},
			expectedPorts: map[uint16]uint16{56789: 40000},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000, udpWarned: true}},
				grantedLifetime: time.Minute,
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			portForwarder, objects := testCase.makePortForwarder(ctx, ctrl)

			ports, err := portForwarder.PortForward(ctx, objects)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			if testCase.errTarget != nil {
				assert.ErrorIs(t, err, testCase.errTarget)
			}
			assert.Equal(t, testCase.expectedPorts, ports)
			assert.Equal(t, testCase.expectedState, portForwarder.state)
		})
	}
}

func Test_PortForwarder_KeepPortForward(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		// makePortForwarder also returns the delays of the timers created, which are
		// the timers it hands out in order, with cancel stopping the call under test.
		makePortForwarder func(ctx context.Context, cancel context.CancelFunc, ctrl *gomock.Controller) (
			portForwarder *PortForwarder, objects utils.PortForwardObjects, timerDelays *[]time.Duration)
		expectedDelays []time.Duration
		expectedState  forwardingState
		errTarget      error
		errMessage     string
	}{
		"no_port_forwarded": {
			makePortForwarder: func(_ context.Context, cancel context.CancelFunc, _ *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects, timerDelays *[]time.Duration,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				cancel()
				timerDelays = new([]time.Duration)
				// No client or timer factory, so that creating either fails the test, as none is expected.
				portForwarder = &PortForwarder{}
				objects = utils.PortForwardObjects{Gateway: gateway}
				return portForwarder, objects, timerDelays
			},
			errTarget:  context.Canceled,
			errMessage: "context canceled",
		},
		"canceled_while_waiting": {
			makePortForwarder: func(_ context.Context, cancel context.CancelFunc, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects, timerDelays *[]time.Duration,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().Close().Return(nil)
				canceling := NewMocktimer(ctrl)
				canceling.EXPECT().C().DoAndReturn(func() <-chan time.Time {
					cancel()
					return nil
				})
				canceling.EXPECT().Stop()
				timers := [...]*Mocktimer{canceling}
				timerDelays = new([]time.Duration)
				portForwarder = &PortForwarder{
					state: forwardingState{
						ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
						grantedLifetime: time.Minute,
					},
					newClient: func(string, Logger) gatewayClient { return client },
					newTimer: func(duration time.Duration) timer {
						*timerDelays = append(*timerDelays, duration)
						return timers[len(*timerDelays)-1]
					},
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, objects, timerDelays
			},
			expectedDelays: []time.Duration{45 * time.Second},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: time.Minute,
			},
			errTarget:  context.Canceled,
			errMessage: "context canceled",
		},
		"refreshed_with_a_shorter_lifetime_until_canceled": {
			makePortForwarder: func(ctx context.Context, cancel context.CancelFunc, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects, timerDelays *[]time.Duration,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), 30*time.Second, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), 30*time.Second, nil)
				client.EXPECT().Close().Return(nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("assigned TCP port lifetime 30s differs from requested lifetime 1m0s")
				logger.EXPECT().Debug("assigned UDP port lifetime 30s differs from requested lifetime 1m0s")
				logger.EXPECT().Debug("port forwarded 40000 maintained")
				fired := make(chan time.Time)
				close(fired)
				firing := NewMocktimer(ctrl)
				firing.EXPECT().C().Return(fired)
				canceling := NewMocktimer(ctrl)
				canceling.EXPECT().C().DoAndReturn(func() <-chan time.Time {
					cancel()
					return nil
				})
				canceling.EXPECT().Stop()
				timers := [...]*Mocktimer{firing, canceling}
				timerDelays = new([]time.Duration)
				portForwarder = &PortForwarder{
					state: forwardingState{
						ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
						grantedLifetime: time.Minute,
					},
					newClient: func(vpnInterface string, clientLogger Logger) gatewayClient {
						assert.Equal(ctrl.T, "tun0", vpnInterface)
						assert.Equal(ctrl.T, logger, clientLogger)
						return client
					},
					newTimer: func(duration time.Duration) timer {
						*timerDelays = append(*timerDelays, duration)
						return timers[len(*timerDelays)-1]
					},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, Interface: "tun0", PortsCount: 1}
				return portForwarder, objects, timerDelays
			},
			expectedDelays: []time.Duration{45 * time.Second, 22500 * time.Millisecond},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: 30 * time.Second,
			},
			errTarget:  context.Canceled,
			errMessage: "context canceled",
		},
		"refresh_error": {
			makePortForwarder: func(ctx context.Context, _ context.CancelFunc, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, objects utils.PortForwardObjects, timerDelays *[]time.Duration,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client := NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(41000), time.Minute, nil)
				client.EXPECT().Close().Return(nil)
				fired := make(chan time.Time)
				close(fired)
				firing := NewMocktimer(ctrl)
				firing.EXPECT().C().Return(fired)
				timers := [...]*Mocktimer{firing}
				timerDelays = new([]time.Duration)
				portForwarder = &PortForwarder{
					state: forwardingState{
						ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
						grantedLifetime: time.Minute,
					},
					newClient: func(string, Logger) gatewayClient { return client },
					newTimer: func(duration time.Duration) timer {
						*timerDelays = append(*timerDelays, duration)
						return timers[len(*timerDelays)-1]
					},
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, objects, timerDelays
			},
			expectedDelays: []time.Duration{45 * time.Second},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: time.Minute,
			},
			errTarget:  utils.ErrPortForwardedChange,
			errMessage: "external port changed: from 40000 to 41000",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			portForwarder, objects, timerDelays := testCase.makePortForwarder(ctx, cancel, ctrl)

			err := portForwarder.KeepPortForward(ctx, objects)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			if testCase.errTarget != nil {
				assert.ErrorIs(t, err, testCase.errTarget)
			}
			assert.Equal(t, testCase.expectedDelays, *timerDelays)
			assert.Equal(t, testCase.expectedState, portForwarder.state)
		})
	}
}

func Test_refreshDelay(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		grantedLifetime time.Duration
		delay           time.Duration
	}{
		"requested_lifetime": {
			grantedLifetime: time.Minute,
			delay:           45 * time.Second,
		},
		"longer_lifetime": {
			grantedLifetime: time.Hour,
			delay:           45 * time.Second,
		},
		"shorter_lifetime": {
			grantedLifetime: 30 * time.Second,
			delay:           22500 * time.Millisecond,
		},
		"near_zero_lifetime": {
			grantedLifetime: time.Millisecond,
			delay:           5 * time.Second,
		},
		"no_lifetime": {
			delay: 5 * time.Second,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			delay := refreshDelay(testCase.grantedLifetime)

			assert.Equal(t, testCase.delay, delay)
		})
	}
}

func Test_PortForwarder_refreshPortForward(t *testing.T) {
	t.Parallel()

	errResources := errors.New("result code: out of resources")

	testCases := map[string]struct {
		makePortForwarder func(ctx context.Context, ctrl *gomock.Controller) (
			portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects)
		expectedState forwardingState
		errTarget     error
		errMessage    string
	}{
		"tcp_mapping_error": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(0), uint16(0), time.Duration(0), errResources)
				portForwarder = &PortForwarder{
					state: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
			errTarget:     errResources,
			errMessage:    "adding TCP port mapping",
		},
		"tcp_port_changed": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(41000), time.Minute, nil)
				portForwarder = &PortForwarder{
					state: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
			errTarget:     utils.ErrPortForwardedChange,
			errMessage:    "external port changed: from 40000 to 41000",
		},
		"udp_port_freed": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("external port 40000 is now forwarded over UDP")
				logger.EXPECT().Debug("port forwarded 40000 maintained")
				portForwarder = &PortForwarder{
					state: forwardingState{
						ports: []forwardedPort{{internalPort: 56789, publicPort: 40000, udpWarned: true}},
					},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000}},
				grantedLifetime: time.Minute,
			},
		},
		"udp_deletion_error": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(50000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(0), time.Duration(0)).
					Return(time.Duration(0), uint16(0), uint16(0), time.Duration(0), errResources)
				portForwarder = &PortForwarder{
					state: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
				}
				objects = utils.PortForwardObjects{Gateway: gateway, PortsCount: 1}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
			errTarget:     errResources,
			errMessage:    "deleting UDP port mapping",
		},
		"udp_still_on_another_port": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50000), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(0), time.Duration(0)).
						Return(time.Duration(0), uint16(56789), uint16(0), time.Duration(0), nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50001), time.Minute, nil),
				)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Warn("external port 40000 is not forwarded over UDP, " +
					"keeping it for TCP and retrying UDP at each refresh")
				portForwarder = &PortForwarder{
					state: forwardingState{ports: []forwardedPort{{internalPort: 56789, publicPort: 40000}}},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000, udpWarned: true}},
				grantedLifetime: time.Minute,
			},
		},
		"two_ports_maintained": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(40000), 30*time.Second, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56790), uint16(40001), time.Minute).
						Return(time.Duration(0), uint16(56790), uint16(40001), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56790), uint16(40001), time.Minute).
						Return(time.Duration(0), uint16(56790), uint16(40001), time.Minute, nil),
				)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("port forwarded 40000 maintained")
				logger.EXPECT().Debug("assigned TCP port lifetime 30s differs from requested lifetime 1m0s")
				logger.EXPECT().Debug("port forwarded 40001 maintained")
				portForwarder = &PortForwarder{
					state: forwardingState{ports: []forwardedPort{
						{internalPort: 56789, publicPort: 40000},
						{internalPort: 56790, publicPort: 40001},
					}, grantedLifetime: time.Minute},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 2}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{ports: []forwardedPort{
				{internalPort: 56789, publicPort: 40000},
				{internalPort: 56790, publicPort: 40001},
			}, grantedLifetime: 30 * time.Second},
		},
		"second_port_changed": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56790), uint16(40001), time.Minute).
					Return(time.Duration(0), uint16(56790), uint16(41001), time.Minute, nil)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("port forwarded 40000 maintained")
				portForwarder = &PortForwarder{
					state: forwardingState{ports: []forwardedPort{
						{internalPort: 56789, publicPort: 40000},
						{internalPort: 56790, publicPort: 40001},
					}, grantedLifetime: time.Minute},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 2}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{ports: []forwardedPort{
				{internalPort: 56789, publicPort: 40000},
				{internalPort: 56790, publicPort: 40001},
			}, grantedLifetime: time.Minute},
			errTarget:  utils.ErrPortForwardedChange,
			errMessage: "external port changed: from 40001 to 41001",
		},
		"udp_still_not_forwarded": {
			makePortForwarder: func(ctx context.Context, ctrl *gomock.Controller) (
				portForwarder *PortForwarder, client *MockgatewayClient, objects utils.PortForwardObjects,
			) {
				gateway := netip.AddrFrom4([4]byte{10, 0, 0, 1})
				client = NewMockgatewayClient(ctrl)
				client.EXPECT().AddPortMapping(ctx, gateway, "tcp", uint16(56789), uint16(40000), time.Minute).
					Return(time.Duration(0), uint16(56789), uint16(40000), time.Minute, nil)
				gomock.InOrder(
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50000), time.Minute, nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(0), time.Duration(0)).
						Return(time.Duration(0), uint16(56789), uint16(0), time.Duration(0), nil),
					client.EXPECT().AddPortMapping(ctx, gateway, "udp", uint16(56789), uint16(40000), time.Minute).
						Return(time.Duration(0), uint16(56789), uint16(50001), time.Minute, nil),
				)
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("external port 40000 is still not forwarded over UDP")
				portForwarder = &PortForwarder{
					state: forwardingState{
						ports: []forwardedPort{{internalPort: 56789, publicPort: 40000, udpWarned: true}},
					},
				}
				objects = utils.PortForwardObjects{Logger: logger, Gateway: gateway, PortsCount: 1}
				return portForwarder, client, objects
			},
			expectedState: forwardingState{
				ports:           []forwardedPort{{internalPort: 56789, publicPort: 40000, udpWarned: true}},
				grantedLifetime: time.Minute,
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			portForwarder, client, objects := testCase.makePortForwarder(ctx, ctrl)

			err := portForwarder.refreshPortForward(ctx, client, objects)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, testCase.errMessage)
			}
			if testCase.errTarget != nil {
				assert.ErrorIs(t, err, testCase.errTarget)
			}
			assert.Equal(t, testCase.expectedState, portForwarder.state)
		})
	}
}

func Test_forwardedPort_recordUDP(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		port         forwardedPort
		makeLogger   func(ctrl *gomock.Controller) utils.Logger
		udpMapped    bool
		expectedPort forwardedPort
	}{
		"udp_mapped": {
			port: forwardedPort{internalPort: 56789, publicPort: 40000},
			makeLogger: func(_ *gomock.Controller) utils.Logger {
				return nil
			},
			udpMapped:    true,
			expectedPort: forwardedPort{internalPort: 56789, publicPort: 40000},
		},
		"udp_mapped_again": {
			port: forwardedPort{internalPort: 56789, publicPort: 40000, udpWarned: true},
			makeLogger: func(ctrl *gomock.Controller) utils.Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("external port 40000 is now forwarded over UDP")
				return logger
			},
			udpMapped:    true,
			expectedPort: forwardedPort{internalPort: 56789, publicPort: 40000},
		},
		"udp_not_mapped": {
			port: forwardedPort{internalPort: 56789, publicPort: 40000},
			makeLogger: func(ctrl *gomock.Controller) utils.Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Warn("external port 40000 is not forwarded over UDP, " +
					"keeping it for TCP and retrying UDP at each refresh")
				return logger
			},
			expectedPort: forwardedPort{internalPort: 56789, publicPort: 40000, udpWarned: true},
		},
		"udp_still_not_mapped": {
			port: forwardedPort{internalPort: 56789, publicPort: 40000, udpWarned: true},
			makeLogger: func(ctrl *gomock.Controller) utils.Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("external port 40000 is still not forwarded over UDP")
				return logger
			},
			expectedPort: forwardedPort{internalPort: 56789, publicPort: 40000, udpWarned: true},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			logger := testCase.makeLogger(ctrl)
			port := testCase.port

			port.recordUDP(logger, testCase.udpMapped)

			assert.Equal(t, testCase.expectedPort, port)
		})
	}
}
