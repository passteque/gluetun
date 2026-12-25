//go:build linux

package netlink

import "golang.org/x/sys/unix"

// Route types and scopes from the Linux kernel rtnetlink API, see
// include/uapi/linux/rtnetlink.h.
const (
	RouteTypeUnreachable = unix.RTN_UNREACHABLE
	RouteTypeProhibit    = unix.RTN_PROHIBIT
	RouteTypeBlackhole   = unix.RTN_BLACKHOLE

	ScopeNowhere = unix.RT_SCOPE_NOWHERE
)
