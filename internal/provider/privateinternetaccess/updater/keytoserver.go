package updater

import (
	"net/netip"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

// serverKey identifies a single OpenVPN server, for one network protocol.
// Distinct regions can share the same certificate common name, so the region name
// is part of the key. The private internet access feed also assigns distinct IP
// addresses to the ovpntcp and ovpnudp records of the same server, so the network
// protocol is part of the key too: merging the two records would add UDP-only IP
// addresses to the TCP server, which OpenVPN would then try to reach over TCP.
// See https://github.com/passteque/gluetun/issues/3488.
type serverKey struct {
	region   string
	name     string
	protocol string
}

type keyToServer map[serverKey]models.Server

func (kts keyToServer) add(region, name, hostname, protocol string,
	portForward bool, ip netip.Addr,
) (change bool) {
	switch protocol {
	case constants.TCP, constants.UDP:
	default:
		panic("unknown network protocol: " + protocol)
	}

	key := serverKey{region: region, name: name, protocol: protocol}

	server, ok := kts[key]
	if !ok {
		change = true
		server.VPN = vpn.OpenVPN
		server.ServerName = name
		server.Hostname = hostname
		server.Region = region
		server.PortForward = portForward
		server.TCP = protocol == constants.TCP
		server.UDP = protocol == constants.UDP
	}

	ipFound := false
	for _, existingIP := range server.IPs {
		if ip == existingIP {
			ipFound = true
			break
		}
	}

	if !ipFound {
		change = true
		server.IPs = append(server.IPs, ip)
	}

	kts[key] = server

	return change
}

func (kts keyToServer) toServersSlice() (servers []models.Server) {
	servers = make([]models.Server, 0, len(kts))
	for _, server := range kts {
		servers = append(servers, server)
	}
	return servers
}
