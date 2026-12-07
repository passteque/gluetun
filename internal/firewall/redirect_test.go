package firewall

import (
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
)

func Test_Config_RedirectPort(t *testing.T) {
	t.Parallel()

	const (
		iptablesBinary  = "/sbin/iptables"
		ip6tablesBinary = "/sbin/ip6tables"
		intf            = "tun0"
		sourcePort      = uint16(47918)
		destinationPort = uint16(1550)
	)
	errTest := errors.New("test error")

	testCases := map[string]struct {
		enabled          bool
		ip6Tables        string
		portRedirections portRedirections
		makeRunner       func(ctrl *gomock.Controller) *MockCmdRunner
		makeLogger       func(ctrl *gomock.Controller) *MockLogger
		errWrapped       error
		errContains      string
	}{
		"success": {
			enabled:   true,
			ip6Tables: ip6tablesBinary,
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^--append$", "^INPUT$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^-m$", "^tcp$", "^--dport$", "^1550$", "^-j$", "^ACCEPT$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^udp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^--append$", "^INPUT$", "^-i$", "^tun0$",
					"^-p$", "^udp$", "^-m$", "^udp$", "^--dport$", "^1550$", "^-j$", "^ACCEPT$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(ip6tablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(ip6tablesBinary,
					"^--append$", "^INPUT$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^-m$", "^tcp$", "^--dport$", "^1550$", "^-j$", "^ACCEPT$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(ip6tablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^udp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(ip6tablesBinary,
					"^--append$", "^INPUT$", "^-i$", "^tun0$",
					"^-p$", "^udp$", "^-m$", "^udp$", "^--dport$", "^1550$", "^-j$", "^ACCEPT$")).
					Return("", nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat --append PREROUTING -i tun0 -p tcp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				logger.EXPECT().Debug("/sbin/iptables --append INPUT -i tun0 -p tcp -m tcp --dport 1550 -j ACCEPT")
				logger.EXPECT().Debug("/sbin/iptables -t nat --append PREROUTING -i tun0 -p udp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				logger.EXPECT().Debug("/sbin/iptables --append INPUT -i tun0 -p udp -m udp --dport 1550 -j ACCEPT")
				logger.EXPECT().Debug("/sbin/ip6tables -t nat --append PREROUTING -i tun0 -p tcp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				logger.EXPECT().Debug("/sbin/ip6tables --append INPUT -i tun0 -p tcp -m tcp --dport 1550 -j ACCEPT")
				logger.EXPECT().Debug("/sbin/ip6tables -t nat --append PREROUTING -i tun0 -p udp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				logger.EXPECT().Debug("/sbin/ip6tables --append INPUT -i tun0 -p udp -m udp --dport 1550 -j ACCEPT")
				return logger
			},
		},
		"success_ipv6_unavailable": {
			enabled: true,
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^--append$", "^INPUT$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^-m$", "^tcp$", "^--dport$", "^1550$", "^-j$", "^ACCEPT$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^udp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("", nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^--append$", "^INPUT$", "^-i$", "^tun0$",
					"^-p$", "^udp$", "^-m$", "^udp$", "^--dport$", "^1550$", "^-j$", "^ACCEPT$")).
					Return("", nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat --append PREROUTING -i tun0 -p tcp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				logger.EXPECT().Debug("/sbin/iptables --append INPUT -i tun0 -p tcp -m tcp --dport 1550 -j ACCEPT")
				logger.EXPECT().Debug("/sbin/iptables -t nat --append PREROUTING -i tun0 -p udp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				logger.EXPECT().Debug("/sbin/iptables --append INPUT -i tun0 -p udp -m udp --dport 1550 -j ACCEPT")
				return logger
			},
		},
		"success_redirection_already_exists": {
			enabled:   true,
			ip6Tables: ip6tablesBinary,
			portRedirections: portRedirections{
				{interfaceName: intf, sourcePort: sourcePort, destinationPort: destinationPort},
			},
		},
		"firewall_disabled": {
			enabled: false,
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Info("firewall disabled, only updating redirected ports internal state")
				return logger
			},
		},
		"failure_iptables_command_fails": {
			enabled:   true,
			ip6Tables: ip6tablesBinary,
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary,
					"^-t$", "^nat$", "^--append$", "^PREROUTING$", "^-i$", "^tun0$",
					"^-p$", "^tcp$", "^--dport$", "^47918$", "^-j$", "^REDIRECT$", "^--to-ports$", "^1550$")).
					Return("details", errTest)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat --append PREROUTING -i tun0 -p tcp --dport 47918 -j REDIRECT --to-ports 1550") //nolint:lll
				return logger
			},
			errWrapped: errTest,
			errContains: "redirecting port: redirecting IPv4 source port 47918 to " +
				"destination port 1550 on interface tun0",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			var runner *MockCmdRunner
			if testCase.makeRunner != nil {
				runner = testCase.makeRunner(ctrl)
			}
			var logger *MockLogger
			if testCase.makeLogger != nil {
				logger = testCase.makeLogger(ctrl)
			}
			config := &Config{
				runner:           runner,
				logger:           logger,
				ipTables:         iptablesBinary,
				ip6Tables:        testCase.ip6Tables,
				enabled:          testCase.enabled,
				portRedirections: testCase.portRedirections,
			}

			err := config.RedirectPort(t.Context(), intf, sourcePort, destinationPort)
			if testCase.errWrapped == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, testCase.errWrapped)
				assert.ErrorContains(t, err, testCase.errContains)
			}
		})
	}
}
