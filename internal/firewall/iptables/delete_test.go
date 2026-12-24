package iptables

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_isDeleteMatchInstruction(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		instruction   string
		isDeleteMatch bool
	}{
		"not_delete": {
			instruction: "-t nat -A PREROUTING -i tun0 -j ACCEPT",
		},
		"malformed_missing_chain_name": {
			instruction: "-t nat -D",
		},
		"delete_chain_name_last_field": {
			instruction:   "-t nat --delete PREROUTING",
			isDeleteMatch: true,
		},
		"delete_match": {
			instruction:   "-t nat --delete PREROUTING -i tun0 -j ACCEPT",
			isDeleteMatch: true,
		},
		"delete_line_number_last_field": {
			instruction: "-t nat -D PREROUTING 2",
		},
		"delete_line_number": {
			instruction: "-t nat -D PREROUTING 2 -i tun0 -j ACCEPT",
		},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			isDeleteMatch := isDeleteMatchInstruction(testCase.instruction)

			assert.Equal(t, testCase.isDeleteMatch, isDeleteMatch)
		})
	}
}

func newCmdMatcherListRules(iptablesBinary, table, chain string) *cmdMatcher { //nolint:unparam
	return newCmdMatcher(iptablesBinary, "^-t$", "^"+table+"$", "^-L$", "^"+chain+"$",
		"^--line-numbers$", "^-n$", "^-v$")
}

func Test_deleteIPTablesRule(t *testing.T) {
	t.Parallel()

	const iptablesBinary = "/sbin/iptables"

	testCases := map[string]struct {
		instruction string
		makeRunner  func(ctrl *gomock.Controller) *MockCmdRunner
		makeLogger  func(ctrl *gomock.Controller) *MockLogger
		errMessage  string
	}{
		"invalid_instruction": {
			instruction: "invalid",
			errMessage: "parsing iptables command: parsing \"invalid\": " +
				"iptables command is malformed: flag \"invalid\" requires a value, but got none",
		},
		"list_error": {
			instruction: "-t nat --delete PREROUTING -i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().
					Run(newCmdMatcherListRules(iptablesBinary, "nat", "PREROUTING")).
					Return("", errors.New("test error"))
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat -L PREROUTING --line-numbers -n -v")
				return logger
			},
			errMessage: `finding iptables chain rule line number: command failed: ` +
				`"/sbin/iptables -t nat -L PREROUTING --line-numbers -n -v": test error`,
		},
		"rule_not_found": {
			instruction: "-t nat --delete PREROUTING -i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcherListRules(iptablesBinary, "nat", "PREROUTING")).
					Return(`Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)
		num   pkts bytes target     prot opt in     out     source               destination
		1        0     0 REDIRECT   6    --  tun0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:5000 redir ports 9999`, //nolint:lll
						nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat -L PREROUTING --line-numbers -n -v")
				logger.EXPECT().Debug("rule matching \"-t nat --delete PREROUTING " +
					"-i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678\" not found")
				return logger
			},
		},
		"rule_found_delete_error": {
			instruction: "-t nat --delete PREROUTING -i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcherListRules(iptablesBinary, "nat", "PREROUTING")).
					Return("Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)\n"+
						"num   pkts bytes target     prot opt in     out     source               destination         \n"+
						"1        0     0 REDIRECT   6    --  tun0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:5000 redir ports 9999\n"+ //nolint:lll
						"2        0     0 REDIRECT   6    --  tun0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:43716 redir ports 5678\n", //nolint:lll
						nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary, "^-t$", "^nat$",
					"^-D$", "^PREROUTING$", "^2$")).Return("details", errors.New("test error"))
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat -L PREROUTING --line-numbers -n -v")
				logger.EXPECT().Debug("found iptables chain rule matching \"-t nat --delete PREROUTING " +
					"-i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678\" at line number 2")
				logger.EXPECT().Debug("/sbin/iptables -t nat -D PREROUTING 2")
				return logger
			},
			errMessage: "command failed: \"/sbin/iptables -t nat -D PREROUTING 2\": test error: details",
		},
		"rule_found_delete_success": {
			instruction: "-t nat --delete PREROUTING -i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcherListRules(iptablesBinary, "nat", "PREROUTING")).
					Return("Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)\n"+
						"num   pkts bytes target     prot opt in     out     source               destination         \n"+
						"1        0     0 REDIRECT   6    --  tun0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:5000 redir ports 9999\n"+ //nolint:lll
						"2        0     0 REDIRECT   6    --  tun0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:43716 redir ports 5678\n", //nolint:lll
						nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary, "^-t$", "^nat$",
					"^-D$", "^PREROUTING$", "^2$")).Return("", nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t nat -L PREROUTING --line-numbers -n -v")
				logger.EXPECT().Debug("found iptables chain rule matching \"-t nat --delete PREROUTING " +
					"-i tun0 -p tcp --dport 43716 -j REDIRECT --to-ports 5678\" at line number 2")
				logger.EXPECT().Debug("/sbin/iptables -t nat -D PREROUTING 2")
				return logger
			},
		},
		"rule_found_after_unsupported_rules": {
			instruction: "--delete INPUT -i tun0 -p tcp -m tcp --dport 43210 -j ACCEPT",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcherListRules(iptablesBinary, "filter", "INPUT")).
					Return("Chain INPUT (policy DROP 0 packets, 0 bytes)\n"+
						"num   pkts bytes target     prot opt in     out     source               destination         \n"+
						"1        0     0 ACCEPT     udp  --  eth0   *       0.0.0.0/0            0.0.0.0/0            udp dpts:6881:6889\n"+ //nolint:lll
						"2        0     0 ACCEPT     tcp  --  eth0   *       0.0.0.0/0            0.0.0.0/0            multiport dports 80,443\n"+ //nolint:lll
						"3        0     0 LOG        all  --  *      *       0.0.0.0/0            0.0.0.0/0            LOG flags 0 level 4\n"+ //nolint:lll
						"4        0     0 ACCEPT     tcp  --  tun0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:43210\n", //nolint:lll
						nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary, "^-t$", "^filter$",
					"^-D$", "^INPUT$", "^4$")).Return("", nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t filter -L INPUT --line-numbers -n -v")
				logger.EXPECT().Debug("found iptables chain rule matching \"--delete INPUT " +
					"-i tun0 -p tcp -m tcp --dport 43210 -j ACCEPT\" at line number 4")
				logger.EXPECT().Debug("/sbin/iptables -t filter -D INPUT 4")
				return logger
			},
		},
		"rule_not_found_with_unsupported_rules": {
			instruction: "--delete INPUT -i tun0 -p tcp -m tcp --dport 43210 -j ACCEPT",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcherListRules(iptablesBinary, "filter", "INPUT")).
					Return("Chain INPUT (policy DROP 0 packets, 0 bytes)\n"+
						"num   pkts bytes target     prot opt in     out     source               destination         \n"+
						"1        0     0 LOG        all  --  *      *       0.0.0.0/0            0.0.0.0/0            LOG flags 0 level 4\n"+ //nolint:lll
						"2        0     0 ACCEPT     udp  --  eth0   *       0.0.0.0/0            0.0.0.0/0            udp dpts:6881:6889\n", //nolint:lll
						nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t filter -L INPUT --line-numbers -n -v")
				return logger
			},
			errMessage: "finding iptables chain rule line number: rule not found and 2 rules could not be parsed: " +
				"parsing chain rule \"1        0     0 LOG        all  --  *      *       0.0.0.0/0            " +
				"0.0.0.0/0            LOG flags 0 level 4\": parsing optional fields: " +
				"chain rule is malformed: unexpected optional field: LOG\n" +
				"parsing chain rule \"2        0     0 ACCEPT     udp  --  eth0   *       0.0.0.0/0            " +
				"0.0.0.0/0            udp dpts:6881:6889\": parsing optional fields: parsing UDP optional fields: " +
				"unknown UDP optional field: dpts:6881:6889",
		},
		"delete_connmark_rule_found_success": {
			instruction: "-D OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -m connmark --mark 0x567 -j ACCEPT",
			makeRunner: func(ctrl *gomock.Controller) *MockCmdRunner {
				runner := NewMockCmdRunner(ctrl)
				runner.EXPECT().Run(newCmdMatcherListRules(iptablesBinary, "filter", "OUTPUT")).
					Return("Chain OUTPUT (policy ACCEPT 0 packets, 0 bytes)\n"+
						"num   pkts bytes target     prot opt in     out     source               destination         \n"+
						"1        0     0 ACCEPT     0    --  *       *       0.0.0.0/0            0.0.0.0/0            "+
						"ctstate RELATED,ESTABLISHED connmark match 0x567\n",
						nil)
				runner.EXPECT().Run(newCmdMatcher(iptablesBinary, "^-t$", "^filter$",
					"^-D$", "^OUTPUT$", "^1$")).Return("", nil)
				return runner
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debug("/sbin/iptables -t filter -L OUTPUT --line-numbers -n -v")
				logger.EXPECT().Debug("found iptables chain rule matching \"-D OUTPUT -m conntrack " +
					"--ctstate RELATED,ESTABLISHED -m connmark --mark 0x567 -j ACCEPT\" at line number 1")
				logger.EXPECT().Debug("/sbin/iptables -t filter -D OUTPUT 1")
				return logger
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			ctx := context.Background()
			instruction := testCase.instruction
			var runner *MockCmdRunner
			if testCase.makeRunner != nil {
				runner = testCase.makeRunner(ctrl)
			}
			var logger *MockLogger
			if testCase.makeLogger != nil {
				logger = testCase.makeLogger(ctrl)
			}

			err := deleteIPTablesRule(ctx, iptablesBinary, instruction, runner, logger)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
