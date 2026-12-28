package settings

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/validate"
	"github.com/qdm12/gotree"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Wireguard contains settings to configure the Wireguard client.
type Wireguard struct {
	// PrivateKey is the Wireguard client peer private key.
	// It cannot be nil in the internal state.
	PrivateKey *string `json:"private_key"`
	// PreSharedKey is the Wireguard pre-shared key.
	// It can be the empty string to indicate there
	// is no pre-shared key.
	// It cannot be nil in the internal state.
	PreSharedKey *string `json:"pre_shared_key"`
	// Addresses are the Wireguard interface addresses.
	Addresses []netip.Prefix `json:"addresses"`
	// AllowedIPs are the Wireguard allowed IPs.
	// If left unset, they default to "0.0.0.0/0"
	// and, if IPv6 is supported, "::0".
	AllowedIPs []netip.Prefix `json:"allowed_ips"`
	// Interface is the name of the Wireguard interface
	// to create. It cannot be the empty string in the
	// internal state.
	Interface                   string         `json:"interface"`
	PersistentKeepaliveInterval *time.Duration `json:"persistent_keep_alive_interval"`
	// Maximum Transmission Unit (MTU) of the Wireguard interface.
	// It cannot be nil in the internal state, and defaults to
	// 0 indicating to use PMTUD.
	MTU *uint32 `json:"mtu"`
	// Implementation is the Wireguard implementation to use.
	// It can be "auto", "userspace" or "kernelspace".
	// It defaults to "auto" and cannot be the empty string
	// in the internal state.
	Implementation string `json:"implementation"`
	// GSO enables wireguard-go's GRO/GSO batched TUN I/O by creating
	// the WireGuard TUN device with IFF_VNET_HDR. It should be disabled
	// on kernels (e.g. certain NAS devices) that claim IFF_VNET_HDR
	// support but return EINVAL when wireguard-go writes GRO-coalesced
	// packets with virtio_net_hdr structs under load.
	// It defaults to true and cannot be nil in the internal state.
	GSO *bool `json:"gso"`
}

var regexpInterfaceName = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

// Validate validates Wireguard settings.
// It should only be ran if the VPN type chosen is Wireguard or AmneziaWg.
func (w Wireguard) validate(vpnProvider string, ipv6Supported, amneziawg bool) (err error) {
	// Validate PrivateKey
	if *w.PrivateKey == "" {
		return errors.New("private key is not set")
	}
	_, err = wgtypes.ParseKey(*w.PrivateKey)
	if err != nil {
		err = fmt.Errorf("private key is not valid: %w", err)
		if vpnProvider == providers.Nordvpn &&
			strings.HasSuffix(err.Error(), "wgtypes: incorrect key size: 48") {
			err = fmt.Errorf("%w - you might be using your access token instead of the Wireguard private key", err)
		}
		return err
	}

	if vpnProvider == providers.Airvpn {
		if *w.PreSharedKey == "" {
			return errors.New("pre-shared key is not set")
		}
	}

	// Validate PreSharedKey
	if *w.PreSharedKey != "" { // Note: this is optional
		_, err = wgtypes.ParseKey(*w.PreSharedKey)
		if err != nil {
			return fmt.Errorf("pre-shared key is not valid: %w", err)
		}
	}

	// Validate Addresses
	if len(w.Addresses) == 0 {
		return errors.New("interface address is not set")
	}

	hasIPv4 := false
	for i, ipNet := range w.Addresses {
		switch {
		case !ipNet.IsValid():
			return fmt.Errorf("interface address is not set: for address at index %d", i)
		case ipNet.Addr().Is4():
			hasIPv4 = true
		}
	}
	if !hasIPv4 && !ipv6Supported {
		return fmt.Errorf("no IPv4 interface addresses in %v but IPv6 is not supported",
			w.Addresses)
	}

	// Validate AllowedIPs
	// WARNING: do not check for IPv6 networks in the allowed IPs,
	// the wireguard code will take care to ignore it.
	if len(w.AllowedIPs) == 0 {
		return errors.New("allowed IPs is not set")
	}
	for i, allowedIP := range w.AllowedIPs {
		if !allowedIP.IsValid() {
			return fmt.Errorf("allowed IP is not set: for allowed ip %d of %d", i+1, len(w.AllowedIPs))
		}
	}

	if *w.PersistentKeepaliveInterval < 0 {
		return fmt.Errorf("persistent keep alive interval is negative: %s", *w.PersistentKeepaliveInterval)
	}

	// Validate interface
	if !regexpInterfaceName.MatchString(w.Interface) {
		return fmt.Errorf("interface name is not valid: '%s' does not match regex '%s'", w.Interface, regexpInterfaceName)
	}

	if !amneziawg { // amneziawg should have its own Implementation field and ignore this one
		validImplementations := []string{"auto", "userspace", "kernelspace"}
		if err := validate.IsOneOf(w.Implementation, validImplementations...); err != nil {
			return fmt.Errorf("implementation is not valid: %w", err)
		}
	}

	return nil
}

func (w *Wireguard) copy() (copied Wireguard) {
	return Wireguard{
		PrivateKey:                  gosettings.CopyPointer(w.PrivateKey),
		PreSharedKey:                gosettings.CopyPointer(w.PreSharedKey),
		Addresses:                   gosettings.CopySlice(w.Addresses),
		AllowedIPs:                  gosettings.CopySlice(w.AllowedIPs),
		PersistentKeepaliveInterval: gosettings.CopyPointer(w.PersistentKeepaliveInterval),
		Interface:                   w.Interface,
		MTU:                         w.MTU,
		Implementation:              w.Implementation,
		GSO:                         gosettings.CopyPointer(w.GSO),
	}
}

func (w *Wireguard) overrideWith(other Wireguard) {
	w.PrivateKey = gosettings.OverrideWithPointer(w.PrivateKey, other.PrivateKey)
	w.PreSharedKey = gosettings.OverrideWithPointer(w.PreSharedKey, other.PreSharedKey)
	w.Addresses = gosettings.OverrideWithSlice(w.Addresses, other.Addresses)
	w.AllowedIPs = gosettings.OverrideWithSlice(w.AllowedIPs, other.AllowedIPs)
	w.PersistentKeepaliveInterval = gosettings.OverrideWithPointer(w.PersistentKeepaliveInterval,
		other.PersistentKeepaliveInterval)
	w.Interface = gosettings.OverrideWithComparable(w.Interface, other.Interface)
	w.MTU = gosettings.OverrideWithComparable(w.MTU, other.MTU)
	w.Implementation = gosettings.OverrideWithComparable(w.Implementation, other.Implementation)
	w.GSO = gosettings.OverrideWithPointer(w.GSO, other.GSO)
}

func (w *Wireguard) setDefaults(vpnProvider string) {
	w.PrivateKey = gosettings.DefaultPointer(w.PrivateKey, "")
	w.PreSharedKey = gosettings.DefaultPointer(w.PreSharedKey, "")
	switch vpnProvider {
	case providers.Nordvpn:
		defaultNordVPNAddress := netip.AddrFrom4([4]byte{10, 5, 0, 2})
		defaultNordVPNPrefix := netip.PrefixFrom(defaultNordVPNAddress, defaultNordVPNAddress.BitLen())
		w.Addresses = gosettings.DefaultSlice(w.Addresses, []netip.Prefix{defaultNordVPNPrefix})
	case providers.Protonvpn:
		defaultAddresses := []netip.Prefix{
			netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 2, 0, 2}), netip.IPv4Unspecified().BitLen()),
			// 2a07:b944::2:2/128
			netip.PrefixFrom(
				netip.AddrFrom16([16]byte{0x2a, 0x07, 0xb9, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02}), //nolint:lll
				netip.IPv6LinkLocalAllNodes().BitLen()),
		}
		w.Addresses = gosettings.DefaultSlice(w.Addresses, defaultAddresses)
	}
	defaultAllowedIPs := []netip.Prefix{
		netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		netip.PrefixFrom(netip.IPv6Unspecified(), 0),
	}
	w.AllowedIPs = gosettings.DefaultSlice(w.AllowedIPs, defaultAllowedIPs)
	w.PersistentKeepaliveInterval = gosettings.DefaultPointer(w.PersistentKeepaliveInterval, 0)
	w.Interface = gosettings.DefaultComparable(w.Interface, "wg0")
	w.MTU = gosettings.DefaultPointer(w.MTU, 0)
	w.Implementation = gosettings.DefaultComparable(w.Implementation, "auto")
	w.GSO = gosettings.DefaultPointer(w.GSO, true)
}

func (w Wireguard) String() string {
	return w.toLinesNode().String()
}

func (w Wireguard) toLinesNode() (node *gotree.Node) {
	node = gotree.New("Wireguard settings:")

	if *w.PrivateKey != "" {
		s := gosettings.ObfuscateKey(*w.PrivateKey)
		node.Appendf("Private key: %s", s)
	}

	if *w.PreSharedKey != "" {
		s := gosettings.ObfuscateKey(*w.PreSharedKey)
		node.Appendf("Pre-shared key: %s", s)
	}

	addressesNode := node.Appendf("Interface addresses:")
	for _, address := range w.Addresses {
		addressesNode.Append(address.String())
	}

	allowedIPsNode := node.Appendf("Allowed IPs:")
	for _, allowedIP := range w.AllowedIPs {
		allowedIPsNode.Append(allowedIP.String())
	}

	if *w.PersistentKeepaliveInterval > 0 {
		node.Appendf("Persistent keepalive interval: %s", w.PersistentKeepaliveInterval)
	}

	interfaceNode := node.Appendf("Network interface: %s", w.Interface)
	if *w.MTU == 0 {
		interfaceNode.Append("MTU: use path MTU discovery")
	} else {
		interfaceNode.Appendf("MTU: %d", *w.MTU)
	}

	if w.Implementation != "auto" {
		node.Appendf("Implementation: %s", w.Implementation)
	}

	if !*w.GSO {
		node.Append("GSO disabled")
	}

	return node
}

func (w *Wireguard) read(r *reader.Reader, amneziaWG bool) (err error) {
	prefix := "WIREGUARD"
	if amneziaWG {
		prefix = "AMNEZIAWG"
	}
	w.PrivateKey = r.Get(prefix+"_PRIVATE_KEY", reader.ForceLowercase(false))
	w.PreSharedKey = r.Get(prefix+"_PRESHARED_KEY", reader.ForceLowercase(false))
	w.Interface = r.String("VPN_INTERFACE",
		reader.RetroKeys(prefix+"_INTERFACE"), reader.ForceLowercase(false))

	if !amneziaWG {
		w.Implementation = r.String("WIREGUARD_IMPLEMENTATION")
	}

	addressStrings := r.CSV(prefix+"_ADDRESSES", reader.RetroKeys(prefix+"_ADDRESS"))
	// WARNING: do not initialize w.Addresses to an empty slice
	// or the defaults for nordvpn will not work.
	for _, addressString := range addressStrings {
		addressString = strings.TrimSpace(addressString)
		if addressString == "" {
			continue
		} else if !strings.ContainsRune(addressString, '/') {
			addressString += "/32"
		}
		address, err := netip.ParsePrefix(addressString)
		if err != nil {
			return fmt.Errorf("parsing address: %w", err)
		}
		w.Addresses = append(w.Addresses, address)
	}

	w.AllowedIPs, err = r.CSVNetipPrefixes(prefix + "_ALLOWED_IPS")
	if err != nil {
		return err // already wrapped
	}

	if !amneziaWG {
		// AmneziaWG has its own AMNEZIAWG_PERSISTENT_KEEPALIVE_INTERVAL setting,
		// read by the AmneziaWG settings instead, which accepts a range of seconds
		// and, for backward compatibility, the duration format used here.
		w.PersistentKeepaliveInterval, err = parsePersistentKeepaliveInterval(
			r.Get("WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL"))
		if err != nil {
			return fmt.Errorf("WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL: %w", err)
		}
	}

	w.MTU, err = r.Uint32Ptr(prefix + "_MTU")
	if err != nil {
		return err
	}

	w.GSO, err = r.BoolPtr("WIREGUARD_GSO")
	if err != nil {
		return err
	}

	return nil
}

// parsePersistentKeepaliveInterval parses a duration such as `25s`, or one of the
// formats of a Wireguard configuration file: a number of seconds such as `25`,
// or `off`. It returns nil for a nil value.
func parsePersistentKeepaliveInterval(value *string) (interval *time.Duration, err error) {
	if value == nil {
		return nil, nil //nolint:nilnil // a nil value means the setting is not set
	} else if *value == "off" {
		return new(time.Duration(0)), nil
	}

	const base, bitSize = 10, 16
	seconds, err := strconv.ParseUint(*value, base, bitSize)
	if err == nil {
		return new(time.Duration(seconds) * time.Second), nil
	}

	duration, err := time.ParseDuration(*value)
	if err != nil {
		return nil, fmt.Errorf("parsing duration: %w", err)
	}
	return &duration, nil
}
