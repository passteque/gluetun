package updater

import (
	"net/netip"

	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
)

// serverKey identifies a single OpenVPN server. Distinct regions can share the
// same certificate common name, so the region name is part of the key; only the
// TCP and UDP records of the same server, in the same region, are merged.
type serverKey struct {
	region string
	name   string
}

type keyToServer map[serverKey]models.Server

func (kts keyToServer) add(region, name, hostname string,
	tcp, udp, portForward bool, ip netip.Addr,
) (change bool) {
	key := serverKey{region: region, name: name}

	server, ok := kts[key]
	if !ok {
		change = true
		server.VPN = vpn.OpenVPN
		server.ServerName = name
		server.Hostname = hostname
		server.Region = region
		server.PortForward = portForward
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
