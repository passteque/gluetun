//go:build !linux

package netlink

// Route types and scopes values that can never match on non-Linux
// platforms, see route_type_linux.go for the Linux values.
const (
	RouteTypeUnreachable = -1
	RouteTypeProhibit    = -2
	RouteTypeBlackhole   = -3

	ScopeNowhere = -4
)
