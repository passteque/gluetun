package settings

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/qdm12/dns/v2/pkg/provider"
	"github.com/qdm12/gluetun/internal/configuration/settings/helpers"
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gotree"
)

const (
	DNSUpstreamTypeDot   = "dot"
	DNSUpstreamTypeDoh   = "doh"
	DNSUpstreamTypePlain = "plain"
)

// DNS contains settings to configure DNS.
type DNS struct {
	// ServerEnabled indicates if the DNS server should be enabled.
	// It defaults to true and cannot be nil in the internal state.
	ServerEnabled *bool `json:"enabled"`
	// UpstreamType can be [DNSUpstreamTypeDot], [DNSUpstreamTypeDoh]
	// or [DNSUpstreamTypePlain]. It defaults to [DNSUpstreamTypeDot].
	UpstreamType string `json:"upstream_type"`
	// UpdatePeriod is the period to update DNS block lists.
	// It can be set to 0 to disable the update.
	// It defaults to 24h and cannot be nil in
	// the internal state.
	UpdatePeriod *time.Duration
	// Providers is a list of DNS providers.
	// It defaults to ["cloudflare"] and is ignored if the UpstreamType is
	// [DNSUpstreamTypePlain] and the UpstreamPlainAddresses field is set.
	Providers []string `json:"providers"`
	// Caching is true if the server should cache
	// DNS responses.
	Caching *bool `json:"caching"`
	// IPv6 is true if the server should connect over IPv6.
	IPv6 *bool `json:"ipv6"`
	// ResolversCheck is true to detect the DNS resolvers used through the
	// tunnel, by sending DNS queries to ipleak.net. Note this uses a third
	// party service and is done once the tunnel is up. It defaults to false.
	ResolversCheck *bool `json:"resolvers_check"`
	// Blacklist contains settings to configure the filter
	// block lists.
	Blacklist DNSBlacklist
	// UpstreamPlainAddresses are the upstream plaintext DNS resolver
	// addresses to use by the built-in DNS server forwarder.
	// Note, if the upstream type is [dnsUpstreamTypePlain] and this field is set,
	// the Providers field is ignored.
	UpstreamPlainAddresses []netip.AddrPort
	// PublicNamesAsLocal is a list of hostnames that should be resolved
	// as local hostnames, even if they are public. This is useful for
	// split-horizon DNS setups where certain public names should be resolved
	// using local resolvers.
	PublicNamesAsLocal []string `json:"public_names_as_local"`
	// PublicNameserverCIDRsAsLocal is a list of public nameserver IP prefixes that
	// should be considered local when reading the nameservers from the OS, for example
	// from /etc/resolv.conf. For example if you use your own DNS server at 55.66.77.88,
	// then you can set this to 55.66.77.88/32.
	// This is ignored if [DNS.LocalNameservers] is set.
	PublicNameserverCIDRsAsLocal []netip.Prefix `json:"public_nameserver_cidrs_as_local"`
	// LocalNameservers is a list of local nameserver addresses, including port,
	// used to resolve local domain names. For example 192.168.1.1:53.
	// Invalid, unspecified, loopback, multicast and limited broadcast addresses
	// are rejected.
	// If empty, the local nameservers are auto-detected from the system DNS
	// configuration, for example /etc/resolv.conf, at container start.
	// If set, auto-detection is disabled and [DNS.PublicNameserverCIDRsAsLocal] is ignored.
	LocalNameservers []netip.AddrPort `json:"local_nameservers"`
}

func (d DNS) validate() (err error) {
	if !helpers.IsOneOf(d.UpstreamType, DNSUpstreamTypeDot, DNSUpstreamTypeDoh, DNSUpstreamTypePlain) {
		return fmt.Errorf("DNS upstream type is not valid: %s", d.UpstreamType)
	}

	if !*d.ServerEnabled {
		err = d.validateForServerOff()
		if err != nil {
			return err
		}
	}

	const minUpdatePeriod = 30 * time.Second
	if *d.UpdatePeriod != 0 && *d.UpdatePeriod < minUpdatePeriod {
		return fmt.Errorf("update period is too short: %s must be bigger than %s",
			*d.UpdatePeriod, minUpdatePeriod)
	}

	err = d.validateUpstreams()
	if err != nil {
		return err
	}

	err = d.Blacklist.validate()
	if err != nil {
		return err
	}

	for _, prefix := range d.PublicNameserverCIDRsAsLocal {
		switch {
		case prefix.Addr().IsPrivate(), prefix.Addr().IsLoopback():
			return fmt.Errorf("public nameserver prefix %s is not a public address", prefix)
		case !prefix.Addr().IsValid():
			return fmt.Errorf("public nameserver prefix %s is not a valid address", prefix)
		}
	}

	limitedBroadcastIPv4 := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	for _, addrPort := range d.LocalNameservers {
		addr := addrPort.Addr().Unmap()
		switch {
		case !addrPort.IsValid():
			return fmt.Errorf("local nameserver %s is not a valid address", addrPort)
		case addr.IsUnspecified():
			return fmt.Errorf("local nameserver %s is unspecified", addrPort)
		case addr.IsLoopback():
			return fmt.Errorf("local nameserver %s is a loopback address", addrPort)
		case addr.IsMulticast():
			return fmt.Errorf("local nameserver %s is a multicast address", addrPort)
		case addr == limitedBroadcastIPv4:
			return fmt.Errorf("local nameserver %s is a broadcast address", addrPort)
		case addrPort.Port() == 0:
			return fmt.Errorf("local nameserver %s has a zero port", addrPort)
		}
	}

	return nil
}

func (d DNS) validateUpstreams() (err error) {
	if d.UpstreamType != DNSUpstreamTypePlain || len(d.UpstreamPlainAddresses) == 0 {
		providers := provider.NewProviders()
		for _, providerName := range d.Providers {
			provider, err := providers.Get(providerName)
			if err != nil {
				return fmt.Errorf("upstream resolver is not valid: %w", err)
			}
			err = provider.ValidateForType(d.UpstreamType, *d.IPv6)
			if err != nil {
				return fmt.Errorf("upstream resolver %s is not valid for type %s: %w",
					providerName, d.UpstreamType, err)
			}
		}
		return nil
	}

	selectedHasPlainIPv4, selectedHasPlainIPv6 := false, false
	for _, addrPort := range d.UpstreamPlainAddresses {
		if !selectedHasPlainIPv4 && addrPort.Addr().Is4() {
			selectedHasPlainIPv4 = true
		}
		if !selectedHasPlainIPv6 && addrPort.Addr().Is6() {
			selectedHasPlainIPv6 = true
		}
		if selectedHasPlainIPv4 && selectedHasPlainIPv6 {
			break
		}
	}
	switch {
	case *d.IPv6 && !selectedHasPlainIPv6:
		return fmt.Errorf("upstream plain addresses do not contain any IPv6 address: "+
			"in %d addresses", len(d.UpstreamPlainAddresses))
	case !*d.IPv6 && !selectedHasPlainIPv4:
		return fmt.Errorf("upstream plain addresses do not contain any IPv4 address: "+
			"in %d addresses", len(d.UpstreamPlainAddresses))
	}
	return nil
}

func (d DNS) validateForServerOff() (err error) {
	switch {
	case d.UpstreamType != DNSUpstreamTypePlain:
		return fmt.Errorf("upstream type %s must be %s if the built-in DNS server is disabled",
			d.UpstreamType, DNSUpstreamTypePlain)
	case len(d.UpstreamPlainAddresses) == 0:
		return fmt.Errorf("if DNS is disabled, at least one upstream plain address must be set")
	}
	for _, addrPort := range d.UpstreamPlainAddresses {
		const defaultDNSPort = 53
		if addrPort.Port() != defaultDNSPort {
			return fmt.Errorf("invalid DNS port in %s: must be %d", addrPort, defaultDNSPort)
		}
	}
	return nil
}

func (d *DNS) Copy() (copied DNS) {
	return DNS{
		ServerEnabled:                gosettings.CopyPointer(d.ServerEnabled),
		UpstreamType:                 d.UpstreamType,
		UpdatePeriod:                 gosettings.CopyPointer(d.UpdatePeriod),
		Providers:                    gosettings.CopySlice(d.Providers),
		Caching:                      gosettings.CopyPointer(d.Caching),
		IPv6:                         gosettings.CopyPointer(d.IPv6),
		ResolversCheck:               gosettings.CopyPointer(d.ResolversCheck),
		Blacklist:                    d.Blacklist.copy(),
		UpstreamPlainAddresses:       gosettings.CopySlice(d.UpstreamPlainAddresses),
		PublicNamesAsLocal:           gosettings.CopySlice(d.PublicNamesAsLocal),
		PublicNameserverCIDRsAsLocal: gosettings.CopySlice(d.PublicNameserverCIDRsAsLocal),
		LocalNameservers:             gosettings.CopySlice(d.LocalNameservers),
	}
}

// overrideWith overrides fields of the receiver
// settings object with any field set in the other
// settings.
func (d *DNS) overrideWith(other DNS) {
	d.ServerEnabled = gosettings.OverrideWithPointer(d.ServerEnabled, other.ServerEnabled)
	d.UpstreamType = gosettings.OverrideWithComparable(d.UpstreamType, other.UpstreamType)
	d.UpdatePeriod = gosettings.OverrideWithPointer(d.UpdatePeriod, other.UpdatePeriod)
	d.Providers = gosettings.OverrideWithSlice(d.Providers, other.Providers)
	d.Caching = gosettings.OverrideWithPointer(d.Caching, other.Caching)
	d.IPv6 = gosettings.OverrideWithPointer(d.IPv6, other.IPv6)
	d.ResolversCheck = gosettings.OverrideWithPointer(d.ResolversCheck, other.ResolversCheck)
	d.Blacklist.overrideWith(other.Blacklist)
	d.UpstreamPlainAddresses = gosettings.OverrideWithSlice(d.UpstreamPlainAddresses, other.UpstreamPlainAddresses)
	d.PublicNamesAsLocal = gosettings.OverrideWithSlice(d.PublicNamesAsLocal, other.PublicNamesAsLocal)
	d.PublicNameserverCIDRsAsLocal = gosettings.OverrideWithSlice(d.PublicNameserverCIDRsAsLocal,
		other.PublicNameserverCIDRsAsLocal)
	d.LocalNameservers = gosettings.OverrideWithSlice(d.LocalNameservers, other.LocalNameservers)
}

func (d *DNS) setDefaults() {
	d.ServerEnabled = gosettings.DefaultPointer(d.ServerEnabled, true)
	defaultUpstreamType := DNSUpstreamTypeDot
	if !*d.ServerEnabled {
		defaultUpstreamType = DNSUpstreamTypePlain
	}
	d.UpstreamType = gosettings.DefaultComparable(d.UpstreamType, defaultUpstreamType)
	const defaultUpdatePeriod = 24 * time.Hour
	d.UpdatePeriod = gosettings.DefaultPointer(d.UpdatePeriod, defaultUpdatePeriod)
	d.UpstreamPlainAddresses = gosettings.DefaultSlice(d.UpstreamPlainAddresses, []netip.AddrPort{})
	d.Providers = gosettings.DefaultSlice(d.Providers, defaultDNSProviders())
	d.Caching = gosettings.DefaultPointer(d.Caching, true)
	d.IPv6 = gosettings.DefaultPointer(d.IPv6, false)
	d.ResolversCheck = gosettings.DefaultPointer(d.ResolversCheck, false)
	d.Blacklist.setDefaults()
	d.PublicNamesAsLocal = gosettings.DefaultSlice(d.PublicNamesAsLocal, []string{})
	d.PublicNameserverCIDRsAsLocal = gosettings.DefaultSlice(d.PublicNameserverCIDRsAsLocal, []netip.Prefix{})
	d.LocalNameservers = gosettings.DefaultSlice(d.LocalNameservers, []netip.AddrPort{})
}

func defaultDNSProviders() []string {
	return []string{
		provider.Cloudflare().Name,
	}
}

func (d DNS) String() string {
	return d.toLinesNode().String()
}

func (d DNS) toLinesNode() (node *gotree.Node) {
	node = gotree.New("DNS settings:")

	node.Appendf("Resolvers check: %s", gosettings.BoolToYesNo(d.ResolversCheck))

	if !*d.ServerEnabled {
		plainServers := node.Append("Plain DNS servers to use directly:")
		for _, addr := range d.UpstreamPlainAddresses {
			plainServers.Append(addr.String())
		}
		return node
	}

	node.Appendf("Upstream resolver type: %s", d.UpstreamType)

	upstreamResolvers := node.Append("Upstream resolvers:")
	if len(d.UpstreamPlainAddresses) > 0 {
		if d.UpstreamType == DNSUpstreamTypePlain {
			for _, addr := range d.UpstreamPlainAddresses {
				upstreamResolvers.Append(addr.String())
			}
		} else {
			node.Appendf("Upstream plain addresses: ignored because upstream type is not plain")
			for _, provider := range d.Providers {
				upstreamResolvers.Append(provider)
			}
		}
	} else {
		for _, provider := range d.Providers {
			upstreamResolvers.Append(provider)
		}
	}

	node.Appendf("Caching: %s", gosettings.BoolToYesNo(d.Caching))
	node.Appendf("IPv6: %s", gosettings.BoolToYesNo(d.IPv6))

	update := "disabled"
	if *d.UpdatePeriod > 0 {
		update = "every " + d.UpdatePeriod.String()
	}
	node.Appendf("Update period: %s", update)

	node.AppendNode(d.Blacklist.toLinesNode())

	if len(d.PublicNamesAsLocal) > 0 {
		node.Appendf("Public names to resolve using local resolvers: %s",
			strings.Join(d.PublicNamesAsLocal, ", "))
	}

	if len(d.PublicNameserverCIDRsAsLocal) > 0 {
		if len(d.LocalNameservers) > 0 {
			node.Appendf("Public nameserver CIDRs to consider as local: " +
				"ignored because local nameservers are set")
		} else {
			prefixes := make([]string, len(d.PublicNameserverCIDRsAsLocal))
			for i, prefix := range d.PublicNameserverCIDRsAsLocal {
				prefixes[i] = prefix.String()
			}
			node.Appendf("Public nameserver CIDRs to consider as local: %s",
				strings.Join(prefixes, ", "))
		}
	}

	if len(d.LocalNameservers) > 0 {
		nameservers := make([]string, len(d.LocalNameservers))
		for i, addrPort := range d.LocalNameservers {
			nameservers[i] = addrPort.String()
		}
		node.Appendf("Local nameservers: %s", strings.Join(nameservers, ", "))
	}

	return node
}

func (d *DNS) read(r *reader.Reader) (err error) {
	d.ServerEnabled, err = r.BoolPtr("DNS_SERVER", reader.RetroKeys("DOT"))
	if err != nil {
		return err
	}

	d.UpstreamType = r.String("DNS_UPSTREAM_RESOLVER_TYPE")

	d.UpdatePeriod, err = r.DurationPtr("DNS_UPDATE_PERIOD")
	if err != nil {
		return err
	}

	d.Providers = r.CSV("DNS_UPSTREAM_RESOLVERS", reader.RetroKeys("DOT_PROVIDERS"))

	d.Caching, err = r.BoolPtr("DNS_CACHING", reader.RetroKeys("DOT_CACHING"))
	if err != nil {
		return err
	}

	d.IPv6, err = r.BoolPtr("DNS_UPSTREAM_IPV6", reader.RetroKeys("DOT_IPV6"))
	if err != nil {
		return err
	}

	d.ResolversCheck, err = r.BoolPtr("DNS_RESOLVERS_CHECK")
	if err != nil {
		return err
	}

	err = d.Blacklist.read(r)
	if err != nil {
		return err
	}

	err = d.readUpstreamPlainAddresses(r)
	if err != nil {
		return err
	}

	d.PublicNamesAsLocal = r.CSV("DNS_PUBLIC_NAMES_AS_LOCAL")

	d.PublicNameserverCIDRsAsLocal, err = r.CSVNetipPrefixes("DNS_PUBLIC_NAMESERVER_CIDRS_AS_LOCAL")
	if err != nil {
		return err
	}

	d.LocalNameservers, err = r.CSVNetipAddrPorts("DNS_LOCAL_NAMESERVERS")
	if err != nil {
		return err
	}

	return nil
}

func (d *DNS) readUpstreamPlainAddresses(r *reader.Reader) (err error) {
	// If DNS_UPSTREAM_PLAIN_ADDRESSES is set, the user must also set DNS_UPSTREAM_RESOLVER_TYPE=plain
	// for these to be used. This is an added safety measure to reduce misunderstandings, and
	// reduce odd settings overrides.
	d.UpstreamPlainAddresses, err = r.CSVNetipAddrPorts("DNS_UPSTREAM_PLAIN_ADDRESSES")
	if err != nil {
		return err
	}

	// Retro-compatibility - remove in v4
	// If DNS_ADDRESS is set to a non-localhost address, append it to the other
	// upstream plain addresses, assuming port 53, and force the upstream type to plain
	// to maintain retro-compatibility behavior.
	serverAddress, err := r.NetipAddr("DNS_ADDRESS",
		reader.RetroKeys("DNS_PLAINTEXT_ADDRESS"),
		reader.IsRetro("DNS_UPSTREAM_PLAIN_ADDRESSES"))
	if err != nil {
		return err
	} else if !serverAddress.IsValid() {
		return nil
	}
	isLocalhost := serverAddress.Compare(netip.AddrFrom4([4]byte{127, 0, 0, 1})) == 0
	if isLocalhost {
		return nil
	}
	const defaultPlainPort = 53
	addrPort := netip.AddrPortFrom(serverAddress, defaultPlainPort)
	d.UpstreamPlainAddresses = append(d.UpstreamPlainAddresses, addrPort)
	d.UpstreamType = DNSUpstreamTypePlain
	return nil
}
