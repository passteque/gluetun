package dns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/dns/v2/pkg/server"
	"github.com/qdm12/gosettings/validate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Loop_startServer(t *testing.T) {
	t.Parallel()

	errTest := errors.New("test error")

	testCases := map[string]struct {
		serverSettings server.Settings
		makeNewServer  func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
			func(server.Settings) (dnsServer, error), dnsServer, <-chan error)
		makePortRedirector     func(ctrl *gomock.Controller, ctx context.Context) PortRedirector
		makeLogger             func(ctrl *gomock.Controller) Logger
		expectedAddr           netip.AddrPort
		expectedRedirectedPort uint16
		errContains            string
	}{
		"normal_start": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				runError := make(chan error)
				serverMock := NewMockdnsServer(ctrl)
				gomock.InOrder(
					serverMock.EXPECT().Start(ctx).Return(runError, nil),
					serverMock.EXPECT().ListeningAddress().
						Return(netip.MustParseAddrPort("[::]:53"), nil),
				)
				newServer := func(settings server.Settings) (dnsServer, error) {
					require.NotNil(t, settings.ListeningAddress)
					assert.Equal(t, ":53", *settings.ListeningAddress)
					return serverMock, nil
				}
				return newServer, serverMock, runError
			},
			makePortRedirector: func(ctrl *gomock.Controller, _ context.Context) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			expectedAddr: netip.MustParseAddrPort("[::]:53"),
		},
		"privileged_port_validation_error_falls_back": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				runError := make(chan error)
				serverMock := NewMockdnsServer(ctrl)
				gomock.InOrder(
					serverMock.EXPECT().Start(ctx).Return(runError, nil),
					serverMock.EXPECT().ListeningAddress().
						Return(netip.MustParseAddrPort("[::]:43210"), nil),
				)
				calls := 0
				newServer := func(settings server.Settings) (dnsServer, error) {
					calls++
					require.NotNil(t, settings.ListeningAddress)
					switch calls {
					case 1:
						assert.Equal(t, ":53", *settings.ListeningAddress)
						return nil, fmt.Errorf("validating settings: %w", validate.ErrPrivilegedPort)
					case 2:
						assert.Equal(t, ":0", *settings.ListeningAddress)
						return serverMock, nil
					default:
						t.Fatalf("unexpected server creation call %d", calls)
						return nil, errTest
					}
				}
				return newServer, serverMock, runError
			},
			makePortRedirector: func(ctrl *gomock.Controller, ctx context.Context) PortRedirector {
				redirector := NewMockPortRedirector(ctrl)
				redirector.EXPECT().RedirectPort(ctx, "*", uint16(53), uint16(43210)).
					Return(nil)
				return redirector
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("redirecting port 53 to port 43210")
				return logger
			},
			expectedAddr:           netip.MustParseAddrPort("[::]:43210"),
			expectedRedirectedPort: 43210,
		},
		"permission_denied_start_falls_back": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				runError := make(chan error)
				firstServer := NewMockdnsServer(ctrl)
				firstServer.EXPECT().Start(ctx).
					Return(nil, fmt.Errorf("starting server: %w", fs.ErrPermission))

				secondServer := NewMockdnsServer(ctrl)
				gomock.InOrder(
					secondServer.EXPECT().Start(ctx).Return(runError, nil),
					secondServer.EXPECT().ListeningAddress().
						Return(netip.MustParseAddrPort("[::]:43210"), nil),
				)
				calls := 0
				newServer := func(settings server.Settings) (dnsServer, error) {
					calls++
					require.NotNil(t, settings.ListeningAddress)
					switch calls {
					case 1:
						assert.Equal(t, ":53", *settings.ListeningAddress)
						return firstServer, nil
					case 2:
						assert.Equal(t, ":0", *settings.ListeningAddress)
						return secondServer, nil
					default:
						t.Fatalf("unexpected server creation call %d", calls)
						return nil, errTest
					}
				}
				return newServer, secondServer, runError
			},
			makePortRedirector: func(ctrl *gomock.Controller, ctx context.Context) PortRedirector {
				redirector := NewMockPortRedirector(ctrl)
				redirector.EXPECT().RedirectPort(ctx, "*", uint16(53), uint16(43210)).
					Return(nil)
				return redirector
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("redirecting port 53 to port 43210")
				return logger
			},
			expectedAddr:           netip.MustParseAddrPort("[::]:43210"),
			expectedRedirectedPort: 43210,
		},
		"new_server_error": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, _ *gomock.Controller, _ context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				newServer := func(server.Settings) (dnsServer, error) {
					return nil, errTest
				}
				return newServer, nil, nil
			},
			makePortRedirector: func(ctrl *gomock.Controller, _ context.Context) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			errContains: "creating server: test error",
		},
		"start_error": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				serverMock := NewMockdnsServer(ctrl)
				serverMock.EXPECT().Start(ctx).Return(nil, errTest)
				newServer := func(server.Settings) (dnsServer, error) {
					return serverMock, nil
				}
				return newServer, nil, nil
			},
			makePortRedirector: func(ctrl *gomock.Controller, _ context.Context) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			errContains: "starting server: test error",
		},
		"redirect_error_stops_server": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				runError := make(chan error)
				serverMock := NewMockdnsServer(ctrl)
				gomock.InOrder(
					serverMock.EXPECT().Start(ctx).Return(runError, nil),
					serverMock.EXPECT().ListeningAddress().
						Return(netip.MustParseAddrPort("[::]:43210"), nil),
					serverMock.EXPECT().Stop().Return(nil),
				)
				newServer := func(server.Settings) (dnsServer, error) {
					return serverMock, nil
				}
				return newServer, nil, nil
			},
			makePortRedirector: func(ctrl *gomock.Controller, ctx context.Context) PortRedirector {
				redirector := NewMockPortRedirector(ctrl)
				redirector.EXPECT().RedirectPort(ctx, "*", uint16(53), uint16(43210)).
					Return(errTest)
				return redirector
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("redirecting port 53 to port 43210")
				return logger
			},
			errContains: "redirecting port 53 to 43210: test error",
		},
		"privileged_port_error_on_zero_port": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, _ *gomock.Controller, _ context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				calls := 0
				newServer := func(settings server.Settings) (dnsServer, error) {
					calls++
					require.NotNil(t, settings.ListeningAddress)
					switch calls {
					case 1:
						assert.Equal(t, ":53", *settings.ListeningAddress)
					case 2:
						assert.Equal(t, ":0", *settings.ListeningAddress)
					default:
						t.Fatalf("unexpected server creation call %d", calls)
						return nil, errTest
					}
					return nil, fmt.Errorf("validating settings: %w", validate.ErrPrivilegedPort)
				}
				return newServer, nil, nil
			},
			makePortRedirector: func(ctrl *gomock.Controller, _ context.Context) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			errContains: "creating server: validating settings: listening on privileged port is not allowed",
		},
		"permission_denied_on_zero_port": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				firstServer := NewMockdnsServer(ctrl)
				firstServer.EXPECT().Start(ctx).Return(nil, fs.ErrPermission)

				secondServer := NewMockdnsServer(ctrl)
				secondServer.EXPECT().Start(ctx).Return(nil, fs.ErrPermission)

				calls := 0
				newServer := func(settings server.Settings) (dnsServer, error) {
					calls++
					require.NotNil(t, settings.ListeningAddress)
					switch calls {
					case 1:
						assert.Equal(t, ":53", *settings.ListeningAddress)
						return firstServer, nil
					case 2:
						assert.Equal(t, ":0", *settings.ListeningAddress)
						return secondServer, nil
					default:
						t.Fatalf("unexpected server creation call %d", calls)
						return nil, errTest
					}
				}
				return newServer, nil, nil
			},
			makePortRedirector: func(ctrl *gomock.Controller, _ context.Context) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			errContains: "starting server: permission denied",
		},
		"listening_address_error": {
			serverSettings: server.Settings{
				ListeningAddress: new(":53"),
			},
			makeNewServer: func(t *testing.T, ctrl *gomock.Controller, ctx context.Context) (
				func(server.Settings) (dnsServer, error), dnsServer, <-chan error,
			) {
				t.Helper()
				runError := make(chan error)
				serverMock := NewMockdnsServer(ctrl)
				gomock.InOrder(
					serverMock.EXPECT().Start(ctx).Return(runError, nil),
					serverMock.EXPECT().ListeningAddress().Return(netip.AddrPort{}, errTest),
					serverMock.EXPECT().Stop().Return(nil),
				)
				newServer := func(server.Settings) (dnsServer, error) {
					return serverMock, nil
				}
				return newServer, nil, nil
			},
			makePortRedirector: func(ctrl *gomock.Controller, _ context.Context) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
			errContains: "getting server listening address: test error",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ctx := t.Context()

			newServer, expectedServer, expectedRunError := testCase.makeNewServer(t, ctrl, ctx)
			loop := &Loop{
				portRedirector: testCase.makePortRedirector(ctrl, ctx),
				newServer:      newServer,
				logger:         testCase.makeLogger(ctrl),
			}

			server, listeningAddr, runError, err := loop.startServer(ctx, testCase.serverSettings)

			if testCase.errContains != "" {
				assert.ErrorContains(t, err, testCase.errContains)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, expectedServer, server)
			assert.Equal(t, testCase.expectedAddr, listeningAddr)
			assert.Equal(t, testCase.expectedRedirectedPort, loop.redirectedDNSPort)
			assert.Equal(t, expectedRunError, runError)
		})
	}
}

func Test_Loop_removeDNSPortRedirect(t *testing.T) {
	t.Parallel()

	errTest := errors.New("test error")

	testCases := map[string]struct {
		redirectedPort     uint16
		makePortRedirector func(ctrl *gomock.Controller) PortRedirector
		makeLogger         func(ctrl *gomock.Controller) Logger
		expectedRedirected uint16
	}{
		"no_redirect": {
			makePortRedirector: func(ctrl *gomock.Controller) PortRedirector {
				return NewMockPortRedirector(ctrl)
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
		},
		"redirect_removed": {
			redirectedPort: 43210,
			makePortRedirector: func(ctrl *gomock.Controller) PortRedirector {
				redirector := NewMockPortRedirector(ctrl)
				redirector.EXPECT().RedirectPort(context.Background(), "*", uint16(53), uint16(0)).
					Return(nil)
				return redirector
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				return NewMockLogger(ctrl)
			},
		},
		"redirect_removal_error": {
			redirectedPort: 43210,
			makePortRedirector: func(ctrl *gomock.Controller) PortRedirector {
				redirector := NewMockPortRedirector(ctrl)
				redirector.EXPECT().RedirectPort(context.Background(), "*", uint16(53), uint16(0)).
					Return(errTest)
				return redirector
			},
			makeLogger: func(ctrl *gomock.Controller) Logger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Error("removing DNS port redirection: test error")
				return logger
			},
			expectedRedirected: 43210,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			loop := &Loop{
				logger:            testCase.makeLogger(ctrl),
				portRedirector:    testCase.makePortRedirector(ctrl),
				redirectedDNSPort: testCase.redirectedPort,
			}

			loop.removeDNSPortRedirect()

			assert.Equal(t, testCase.expectedRedirected, loop.redirectedDNSPort)
		})
	}
}
