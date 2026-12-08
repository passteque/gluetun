package updater

import (
	"net/netip"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

// serverKey identifies a single server. Distinct regions can share the same
// certificate common name, and a region can serve the same name over both VPN
// types, so the VPN type and the region name are part of the key; only the TCP
// and UDP records of the same server are merged.
type serverKey struct {
	vpn    string
	region string
	name   string
}

type keyToServer map[serverKey]models.Server

func (kts keyToServer) add(vpnType, region, name, hostname string,
	tcp, udp, portForward bool, ip netip.Addr,
) (change bool) {
	key := serverKey{vpn: vpnType, region: region, name: name}

	server, ok := kts[key]
	if !ok {
		change = true
		server.VPN = vpnType
		server.ServerName = name
		server.Hostname = hostname
		server.Region = region
		server.PortForward = portForward
		server.WireguardDynamic = vpnType == vpn.Wireguard
	}

	if !server.TCP && tcp {
		change = true
		server.TCP = tcp
	}
	if !server.UDP && udp {
		change = true
		server.UDP = udp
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
