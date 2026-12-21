// Package testcapabilities drops the capabilities of the thread running a
// test, to reproduce the file permission checks of a container started
// without them, for example with cap_drop: ALL. It also skips the tests
// which cannot run in such an environment, for example the ones needing the
// CAP_NET_ADMIN capability to change the network configuration, or the ones
// whose network cannot carry the raw IP packets they send, whatever the
// capabilities of the process running them.
package testcapabilities
