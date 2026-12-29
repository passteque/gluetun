//go:build !linux

package testcapabilities

import "testing"

// SkipWithoutNetAdmin always skips the test, since the CAP_NET_ADMIN probe is
// only implemented on Linux, the only operating system where the program
// changes the network configuration.
func SkipWithoutNetAdmin(t *testing.T) {
	t.Helper()
	t.Skip("skipping test: the CAP_NET_ADMIN probe is only implemented on Linux")
}

// SkipWithoutTun always skips the test, since the TUN device probe is only
// implemented on Linux.
func SkipWithoutTun(t *testing.T) {
	t.Helper()
	t.Skip("skipping test: the TUN device probe is only implemented on Linux")
}

// SkipWithoutWireguard always skips the test, since the Wireguard kernel support
// probe is only implemented on Linux.
func SkipWithoutWireguard(t *testing.T) {
	t.Helper()
	t.Skip("skipping test: the Wireguard kernel support probe is only implemented on Linux")
}

// SkipWithoutRawSockets always skips the test, since the raw socket probe is only
// implemented on Linux.
func SkipWithoutRawSockets(t *testing.T) {
	t.Helper()
	t.Skip("skipping test: the raw socket probe is only implemented on Linux")
}

// SkipWithoutRawNetworking always skips the test, since the raw socket and default
// route probes are only implemented on Linux.
func SkipWithoutRawNetworking(t *testing.T) {
	t.Helper()
	t.Skip("skipping test: the raw networking probe is only implemented on Linux")
}
