// Package testcapabilities drops the capabilities of the thread running a
// test, to reproduce the file permission checks of a container started
// without them, for example with cap_drop: ALL. It also skips the tests
// which cannot run in such an environment, for example the ones needing the
// CAP_NET_ADMIN capability to change the network configuration.
package testcapabilities
