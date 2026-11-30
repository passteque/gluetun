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
