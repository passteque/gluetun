package netlink

import "golang.org/x/sys/unix"

const (
	RouteTypeUnicast     = unix.RTN_UNICAST
	RouteTypeUnreachable = unix.RTN_UNREACHABLE
	ScopeUniverse        = unix.RT_SCOPE_UNIVERSE
	ScopeNowhere         = unix.RT_SCOPE_NOWHERE
	ProtoStatic          = unix.RTPROT_STATIC

	rtTableCompat = unix.RT_TABLE_COMPAT
)
