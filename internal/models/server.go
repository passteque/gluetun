package models

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"

	"github.com/qdm12/gluetun/internal/constants/vpn"
)

type Server struct {
	VPN string `json:"vpn,omitempty"`
	// Surfshark: country is also used for multi-hop
	Country          string       `json:"country,omitempty"`
	Region           string       `json:"region,omitempty"`
	City             string       `json:"city,omitempty"`
	ISP              string       `json:"isp,omitempty"`
	Categories       []string     `json:"categories,omitempty"`
	Owned            bool         `json:"owned,omitempty"`
	Number           uint16       `json:"number,omitempty"`
	ServerName       string       `json:"server_name,omitempty"`
	Hostname         string       `json:"hostname,omitempty"`
	TCP              bool         `json:"tcp,omitempty"`
	UDP              bool         `json:"udp,omitempty"`
	TCPPorts         []uint16     `json:"tcp_ports,omitempty"`
	UDPPorts         []uint16     `json:"udp_ports,omitempty"`
	OvpnX509         string       `json:"x509,omitempty"`
	RetroLoc         string       `json:"retroloc,omitempty"` // TODO remove in v4
	MultiHop         bool         `json:"multihop,omitempty"`
	WgPubKey         string       `json:"wgpubkey,omitempty"`
	WireguardDynamic bool         `json:"wireguard_dynamic,omitempty"`
	Free             bool         `json:"free,omitempty"` // TODO v4 create a SubscriptionTier struct
	Premium          bool         `json:"premium,omitempty"`
	Stream           bool         `json:"stream,omitempty"` // TODO v4 create a Features struct
	SecureCore       bool         `json:"secure_core,omitempty"`
	Tor              bool         `json:"tor,omitempty"`
	PortForward      bool         `json:"port_forward,omitempty"`
	QuantumResistant bool         `json:"quantum_resistant,omitempty"`
	Obfuscated       bool         `json:"obfuscated,omitempty"`
	Dedicated        bool         `json:"dedicated,omitempty"`
	Keep             bool         `json:"keep,omitempty"`
	IPs              []netip.Addr `json:"ips,omitempty"`
}

func (s *Server) HasMinimumInformation() (err error) {
	switch {
	case s.VPN == "":
		return errors.New("vpn field is empty")
	case len(s.IPs) == 0:
		return errors.New("ips field is empty")
	case s.VPN == vpn.Wireguard && (s.TCP || s.UDP):
		return errors.New("no network protocol should be set")
	case s.VPN == vpn.OpenVPN && !s.TCP && !s.UDP:
		return errors.New("both TCP and UDP fields are false for OpenVPN")
	case s.VPN == vpn.Wireguard && s.WireguardDynamic && s.ServerName == "":
		return errors.New("server name field is empty for dynamic wireguard")
	case s.VPN == vpn.Wireguard && s.WgPubKey == "" && !s.WireguardDynamic:
		return errors.New("wireguard public key field is empty")
	default:
		return nil
	}
}

func (s *Server) Equal(other Server) (equal bool) {
	if !comparablesAreEqualNoOrder(s.IPs, other.IPs) ||
		!comparablesAreEqualNoOrder(s.TCPPorts, other.TCPPorts) ||
		!comparablesAreEqualNoOrder(s.UDPPorts, other.UDPPorts) {
		return false
	}

	serverCopy := *s
	serverCopy.IPs = nil
	serverCopy.TCPPorts = nil
	serverCopy.UDPPorts = nil
	other.IPs = nil
	other.TCPPorts = nil
	other.UDPPorts = nil
	return reflect.DeepEqual(serverCopy, other)
}

func comparablesAreEqualNoOrder[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}

	counts := make(map[T]int, len(a))
	for _, element := range a {
		counts[element]++
	}

	for _, element := range b {
		if counts[element] == 0 {
			return false
		}
		counts[element]--
	}

	return true
}

// Key identifies the server, and is used to match persisted servers to keep
// with the hardcoded ones. Distinct servers can share a hostname (e.g. several
// Private Internet Access regions use the same regional hostname), so the
// server name is part of the key.
func (s *Server) Key() (key string) {
	var protocols []string
	if s.TCP {
		protocols = append(protocols, "tcp")
	}
	if s.UDP {
		protocols = append(protocols, "udp")
	}

	return fmt.Sprintf("%s-%s-%s-%s",
		s.VPN, strings.Join(protocols, "-"), s.Hostname, s.ServerName)
}
