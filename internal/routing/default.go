package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/qdm12/gluetun/internal/netlink"
)

type DefaultRoute struct {
	NetInterface string
	Gateway      netip.Addr
	AssignedIP   netip.Addr
	Family       uint8
}

func (d DefaultRoute) String() string {
	return fmt.Sprintf("interface %s, gateway %s, assigned IP %s and family %s",
		d.NetInterface, d.Gateway, d.AssignedIP, netlink.FamilyToString(d.Family))
}

func (r *Routing) DefaultRoutes() (defaultRoutes []DefaultRoute, err error) {
	routes, err := r.netLinker.RouteList(netlink.FamilyAll)
	if err != nil {
		return nil, fmt.Errorf("listing routes: %w", err)
	}

	for _, route := range routes {
		if route.Table != tableMain {
			// ignore non-main table
			continue
		}
		if route.Dst.IsValid() && !route.Dst.Addr().IsUnspecified() {
			continue
		}
		defaultRoute := DefaultRoute{
			Gateway: route.Gw,
			Family:  route.Family,
		}
		linkIndex := route.LinkIndex
		link, err := r.netLinker.LinkByIndex(linkIndex)
		if err != nil {
			return nil, fmt.Errorf("obtaining link by index: for default route at index %d: %w", linkIndex, err)
		}
		defaultRoute.NetInterface = link.Name
		family := netlink.FamilyV6
		if route.Gw.Is4() {
			family = netlink.FamilyV4
		}
		defaultRoute.AssignedIP, err = r.AssignedIP(defaultRoute.NetInterface, family)
		if err != nil {
			return nil, fmt.Errorf("getting assigned IP of %s: %w", defaultRoute.NetInterface, err)
		}

		r.logger.Info("default route found: " + defaultRoute.String())
		defaultRoutes = append(defaultRoutes, defaultRoute)
	}

	if len(defaultRoutes) == 0 {
		return nil, errors.New(r.noDefaultRouteDescription(routes))
	}

	return defaultRoutes, nil
}

// noDefaultRouteDescription describes the network of the container to explain the absence
// of a default route. Either the container has no network connection at all, and only the
// routes of the local routing table maintained by the kernel exist; or its default route
// sits in a routing table other than the main one, for example with policy routing.
func (r *Routing) noDefaultRouteDescription(routes []netlink.Route) string {
	// The error is ignored on purpose: interface names only make the description more
	// readable, and link indices are used in their absence.
	links, _ := r.netLinker.LinkList()
	interfaceNames := make([]string, len(links))
	interfaceNamesByIndex := make(map[uint32]string, len(links))
	for i, link := range links {
		interfaceNames[i] = link.Name
		interfaceNamesByIndex[link.Index] = link.Name
	}

	routeDescriptions := make([]string, 0, len(routes))
	for _, route := range routes {
		if route.Table == tableLocal {
			continue
		}
		routeDescriptions = append(routeDescriptions, describeRoute(route, interfaceNamesByIndex))
	}

	if len(routeDescriptions) == 0 {
		return fmt.Sprintf("no default route: the container has no network connection (interface(s) [%s] and "+
			"no route outside of the local routing table); check it is not on a none network, nor sharing the "+
			"network namespace of a container which does not have a network connection either",
			strings.Join(interfaceNames, " "))
	}

	return fmt.Sprintf("no default route in the main routing table: %d route(s) listed: [%s]",
		len(routes), strings.Join(routeDescriptions, "; "))
}

func describeRoute(route netlink.Route, interfaceNamesByIndex map[uint32]string) string {
	destination := "default"
	if route.Dst.IsValid() && !route.Dst.Addr().IsUnspecified() {
		destination = route.Dst.String()
	}
	description := destination
	if route.Gw.IsValid() {
		description += " via " + route.Gw.String()
	}
	if name, ok := interfaceNamesByIndex[route.LinkIndex]; ok {
		description += " dev " + name
	} else {
		description += fmt.Sprintf(" dev %d", route.LinkIndex)
	}
	if route.Table != tableMain {
		description += fmt.Sprintf(" table %d", route.Table)
	}
	return description
}

func DefaultRoutesInterfaces(defaultRoutes []DefaultRoute) (interfaces []string) {
	interfaces = make([]string, len(defaultRoutes))
	for i := range defaultRoutes {
		interfaces[i] = defaultRoutes[i].NetInterface
	}
	return interfaces
}
