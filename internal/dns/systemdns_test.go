package dns

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_useDNSSystemWide(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		fileContents     string
		makeReadOnly     bool
		makeDirectory    bool
		ips              []netip.Addr
		expectedErrIs    error
		expectedErrFunc  func(resolvConf string) string
		expectedContents string
	}{
		"success_patch": {
			fileContents:     "nameserver 8.8.8.8\nsearch example.com\n",
			expectedContents: "nameserver 127.0.0.1\nsearch example.com\n",
		},
		"match_skips_write": {
			fileContents:     "nameserver 127.0.0.1\noptions ndots:1\n",
			makeReadOnly:     true,
			ips:              []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			expectedContents: "nameserver 127.0.0.1\noptions ndots:1\n",
		},
		"permission_denied": {
			fileContents:  "nameserver 10.96.0.10\n",
			makeReadOnly:  true,
			ips:           []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			expectedErrIs: os.ErrPermission,
			expectedErrFunc: func(resolvConf string) string {
				return fmt.Sprintf("writing resolv file: open %s: permission denied"+
					" - is the file mounted read-only?"+
					" the internal DNS server won't be used by processes other than the gluetun program"+
					"; DNS traffic WILL leak outside the VPN connection to the following private nameservers:"+
					" [10.96.0.10] - the firewall does not block local network traffic", resolvConf)
			},
			expectedContents: "nameserver 10.96.0.10\n",
		},
		"error_not_permission": {
			makeDirectory: true,
			expectedErrFunc: func(resolvConf string) string {
				return "resolv path is a directory: " + resolvConf
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			if testCase.makeReadOnly && (runtime.GOOS == "windows" || os.Geteuid() == 0) {
				t.Skip("cannot make files read-only for the current user")
			}

			dir := t.TempDir()
			resolvConf := filepath.Join(dir, "resolv.conf")

			if testCase.makeDirectory {
				resolvConf = dir
			} else {
				require.NoError(t, os.WriteFile(resolvConf, []byte(testCase.fileContents), 0o600))
				if testCase.makeReadOnly {
					require.NoError(t, os.Chmod(resolvConf, 0o444))
				}
			}

			err := UseDNSSystemWide(resolvConf, testCase.ips)

			if testCase.expectedErrFunc == nil {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, testCase.expectedErrFunc(resolvConf))
			}
			if testCase.expectedErrIs != nil {
				assert.ErrorIs(t, err, testCase.expectedErrIs)
			}

			if !testCase.makeDirectory {
				contents, readErr := os.ReadFile(resolvConf)
				require.NoError(t, readErr)
				assert.Equal(t, testCase.expectedContents, string(contents))
			}
		})
	}
}

func Test_addContextToResolvConfWriteError(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		fileExists      bool
		fileContents    string
		ips             []netip.Addr
		expectedErrFunc func(resolvConf string) string
	}{
		"private_nameservers_leak": {
			fileExists:   true,
			fileContents: "nameserver 10.96.0.10\nnameserver 8.8.8.8\n",
			ips:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			expectedErrFunc: func(string) string {
				return "writing resolv file: permission denied - is the file mounted read-only?" +
					" the internal DNS server won't be used by processes other than the gluetun program" +
					"; DNS traffic WILL leak outside the VPN connection to the following private nameservers:" +
					" [10.96.0.10] - the firewall does not block local network traffic"
			},
		},
		"public_nameservers_no_leak": {
			fileExists:   true,
			fileContents: "nameserver 8.8.8.8\nnameserver 127.0.0.1\n",
			ips:          []netip.Addr{netip.MustParseAddr("8.8.8.8")},
			expectedErrFunc: func(string) string {
				return "writing resolv file: permission denied - is the file mounted read-only?" +
					"; DNS traffic will not leak outside the VPN connection: all the nameservers [8.8.8.8 127.0.0.1]" +
					" are public or loopback addresses, blocked by the firewall when the VPN is down"
			},
		},
		"empty_ips_target_the_internal_loopback_server": {
			fileExists:   true,
			fileContents: "nameserver 1.1.1.1\n",
			expectedErrFunc: func(string) string {
				return "writing resolv file: permission denied - is the file mounted read-only?" +
					" the internal DNS server won't be used by processes other than the gluetun program" +
					"; DNS traffic will not leak outside the VPN connection: all the nameservers [1.1.1.1]" +
					" are public or loopback addresses, blocked by the firewall when the VPN is down"
			},
		},
		"no_nameservers_declared": {
			fileExists: true,
			ips:        []netip.Addr{netip.MustParseAddr("8.8.8.8")},
			expectedErrFunc: func(string) string {
				return "writing resolv file: permission denied - is the file mounted read-only?"
			},
		},
		"get_system_dns_servers_error": {
			ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			expectedErrFunc: func(resolvConf string) string {
				return fmt.Sprintf("writing resolv file: permission denied - is the file mounted read-only?"+
					" the internal DNS server won't be used by processes other than the gluetun program"+
					"; EXPECT DNS TRAFFIC LEAK OUTSIDE THE VPN AT WORST, because no more information can be determined:"+
					" reading resolv file: open %s: no such file or directory",
					resolvConf)
			},
		},
	}

	for testName, testCase := range testCases {
		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			resolvConf := filepath.Join(t.TempDir(), "resolv.conf")
			if testCase.fileExists {
				require.NoError(t, os.WriteFile(resolvConf, []byte(testCase.fileContents), 0o600))
			}

			err := fmt.Errorf("writing resolv file: %w", os.ErrPermission)

			err = addContextToResolvConfWriteError(testCase.ips, resolvConf, err)

			assert.ErrorIs(t, err, os.ErrPermission)
			assert.EqualError(t, err, testCase.expectedErrFunc(resolvConf))
		})
	}
}
