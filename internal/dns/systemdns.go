package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/qdm12/dns/v2/pkg/nameserver"
)

// UseDNSSystemWide makes ips the system wide DNS servers by writing the
// /etc/resolv.conf file. An empty ips defaults to the internal DNS
// server loopback address, see [nameserver.UseDNSSystemWide].
//
// When the write fails with a permission error, for example because the file
// is mounted read-only as on Kubernetes or rootless Podman, extra context is
// added to the error for the user and the caller SHOULD check the error with
// `[errors.Is](err, [os.ErrPermission])` to handle it properly.
// See https://github.com/qdm12/gluetun/issues/3641 for more context.
func UseDNSSystemWide(ips []netip.Addr) (err error) {
	const resolvConfPath = "/etc/resolv.conf"
	return useDNSSystemWide(resolvConfPath, ips)
}

func useDNSSystemWide(resolvConf string, ips []netip.Addr) (err error) {
	settings := nameserver.SettingsSystemDNS{
		IPs:        ips,
		ResolvPath: resolvConf,
	}
	settings.SetDefaults()
	err = nameserver.UseDNSSystemWide(settings)
	if err == nil {
		return nil
	} else if !errors.Is(err, os.ErrPermission) {
		return err
	}

	return addContextToResolvConfWriteError(settings.IPs, resolvConf, err)
}

func addContextToResolvConfWriteError(ips []netip.Addr, resolvConf string, err error) error {
	err = fmt.Errorf("%w - is the file mounted read-only?", err)

	if !slices.ContainsFunc(ips, func(ip netip.Addr) bool {
		return !ip.IsLoopback()
	}) {
		err = fmt.Errorf("%w the internal DNS server won't be used by processes other than the gluetun program", err)
	}

	existingIPs, getErr := nameserver.GetSystemDNSServers(resolvConf)
	if getErr != nil {
		err = fmt.Errorf("%w; EXPECT DNS TRAFFIC LEAK OUTSIDE THE VPN AT WORST, "+
			"because no more information can be determined: %w", err, getErr)
		return err
	}

	privateIPs := make([]netip.Addr, 0, len(existingIPs))
	for _, existingIP := range existingIPs {
		if existingIP.IsPrivate() && !existingIP.IsLoopback() {
			privateIPs = append(privateIPs, existingIP)
		}
	}

	switch {
	case len(privateIPs) > 0:
		err = fmt.Errorf("%w; DNS traffic WILL leak outside the VPN connection to the following private nameservers: "+
			"%v - the firewall does not block local network traffic", err, privateIPs)
	case len(existingIPs) > 0:
		err = fmt.Errorf("%w; DNS traffic will not leak outside the VPN connection: all the nameservers"+
			" %v are public or loopback addresses, blocked by the firewall when the VPN is down", err, existingIPs)
	}
	return err
}
