package settings

import (
	"net/netip"
	"testing"

	"github.com/qdm12/dns/v2/pkg/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_defaultDNSProviders(t *testing.T) {
	t.Parallel()

	names := defaultDNSProviders()

	found := false
	providers := provider.NewProviders()
	for _, name := range names {
		provider, err := providers.Get(name)
		require.NoError(t, err)
		if len(provider.Plain.IPv4) > 0 {
			found = true
			break
		}
	}
	require.True(t, found, "no default DNS provider has a plaintext IPv4 address")
}

func Test_DNS_validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings   DNS
		errMessage string
	}{
		"defaults": {},
		"plain_with_default_provider": {
			settings: DNS{UpstreamType: DNSUpstreamTypePlain},
		},
		"plain_with_provider": {
			settings: DNS{
				UpstreamType: DNSUpstreamTypePlain,
				Providers:    []string{"quad9"},
			},
		},
		"plain_with_provider_and_ipv6": {
			settings: DNS{
				UpstreamType: DNSUpstreamTypePlain,
				Providers:    []string{"quad9"},
				IPv6:         new(true),
			},
		},
		"plain_with_ipv4_address": {
			settings: DNS{
				UpstreamType:           DNSUpstreamTypePlain,
				UpstreamPlainAddresses: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")},
			},
		},
		"plain_with_ipv6_enabled_and_ipv4_address_only": {
			settings: DNS{
				UpstreamType:           DNSUpstreamTypePlain,
				UpstreamPlainAddresses: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")},
				IPv6:                   new(true),
			},
			errMessage: "upstream plain addresses do not contain any IPv6 address: in 1 addresses",
		},
		"plain_with_ipv6_disabled_and_ipv6_address_only": {
			settings: DNS{
				UpstreamType:           DNSUpstreamTypePlain,
				UpstreamPlainAddresses: []netip.AddrPort{netip.MustParseAddrPort("[::1]:53")},
			},
			errMessage: "upstream plain addresses do not contain any IPv4 address: in 1 addresses",
		},
		"unknown_provider": {
			settings: DNS{
				Providers: []string{"cloudflare", "unknown"},
			},
			errMessage: "upstream resolver is not valid: provider does not match any known providers: unknown",
		},
		"plain_with_unknown_provider": {
			settings: DNS{
				UpstreamType: DNSUpstreamTypePlain,
				Providers:    []string{"unknown"},
			},
			errMessage: "upstream resolver is not valid: provider does not match any known providers: unknown",
		},
		"plain_address_with_ignored_unknown_provider": {
			settings: DNS{
				UpstreamType:           DNSUpstreamTypePlain,
				Providers:              []string{"unknown"},
				UpstreamPlainAddresses: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")},
			},
		},
		"plain_with_provider_without_plain_address": {
			settings: DNS{
				UpstreamType: DNSUpstreamTypePlain,
				Providers:    []string{"cloudflare mozilla"},
			},
			errMessage: "upstream resolver cloudflare mozilla is not valid for type plain: " +
				"plaintext server IPv4 addresses not set",
		},
		"plain_with_one_of_two_providers_without_plain_address": {
			settings: DNS{
				UpstreamType: DNSUpstreamTypePlain,
				Providers:    []string{"cloudflare", "cloudflare mozilla"},
			},
			errMessage: "upstream resolver cloudflare mozilla is not valid for type plain: " +
				"plaintext server IPv4 addresses not set",
		},
		"plain_with_ipv4_only_provider_and_ipv6": {
			settings: DNS{
				UpstreamType: DNSUpstreamTypePlain,
				Providers:    []string{"quadrant"},
				IPv6:         new(true),
			},
		},
		"local_nameservers": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{
					netip.MustParseAddrPort("192.168.1.1:5353"),
					netip.MustParseAddrPort("[fd00::53]:53"),
				},
			},
		},
		"local_nameserver_non_limited_broadcast_allowed": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{
					netip.MustParseAddrPort("192.168.1.255:53"),
				},
			},
		},
		"local_nameserver_invalid_address": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{{}},
			},
			errMessage: "local nameserver invalid AddrPort is not a valid address",
		},
		"local_nameserver_unspecified_ipv4_address": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")},
			},
			errMessage: "local nameserver 0.0.0.0:53 is unspecified",
		},
		"local_nameserver_unspecified_ipv6_address": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("[::]:53")},
			},
			errMessage: "local nameserver [::]:53 is unspecified",
		},
		"local_nameserver_loopback_ipv4": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")},
			},
			errMessage: "local nameserver 127.0.0.1:53 is a loopback address",
		},
		"local_nameserver_loopback_docker_embedded_dns": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
			},
			errMessage: "local nameserver 127.0.0.11:53 is a loopback address",
		},
		"local_nameserver_loopback_ipv6": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("[::1]:53")},
			},
			errMessage: "local nameserver [::1]:53 is a loopback address",
		},
		"local_nameserver_multicast_ipv4": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("224.0.0.1:53")},
			},
			errMessage: "local nameserver 224.0.0.1:53 is a multicast address",
		},
		"local_nameserver_multicast_ipv6": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("[ff02::1]:53")},
			},
			errMessage: "local nameserver [ff02::1]:53 is a multicast address",
		},
		"local_nameserver_broadcast": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("255.255.255.255:53")},
			},
			errMessage: "local nameserver 255.255.255.255:53 is a broadcast address",
		},
		"local_nameserver_broadcast_ipv4_mapped": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("[::ffff:255.255.255.255]:53")},
			},
			errMessage: "is a broadcast address",
		},
		"local_nameserver_zero_port": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.1:0")},
			},
			errMessage: "local nameserver 192.168.1.1:0 has a zero port",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settings := testCase.settings
			settings.setDefaults()

			err := settings.validate()

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_DNS_String(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings DNS
		s        string
	}{
		"local_nameservers": {
			settings: DNS{
				LocalNameservers: []netip.AddrPort{
					netip.MustParseAddrPort("192.168.1.1:53"),
					netip.MustParseAddrPort("192.168.1.2:5353"),
				},
			},
			s: `DNS settings:
├── Resolvers check: no
├── Upstream resolver type: dot
├── Upstream resolvers:
|   └── Cloudflare
├── Caching: yes
├── IPv6: no
├── Update period: every 24h0m0s
├── DNS filtering settings:
|   ├── Block malicious: yes
|   └── Block ads: no
└── Local nameservers: 192.168.1.1:53, 192.168.1.2:5353`,
		},
		"public_nameserver_cidrs_ignored_with_local_nameservers": {
			settings: DNS{
				PublicNameserverCIDRsAsLocal: []netip.Prefix{
					netip.MustParsePrefix("55.66.77.88/32"),
				},
				LocalNameservers: []netip.AddrPort{
					netip.MustParseAddrPort("192.168.1.1:53"),
				},
			},
			s: `DNS settings:
├── Resolvers check: no
├── Upstream resolver type: dot
├── Upstream resolvers:
|   └── Cloudflare
├── Caching: yes
├── IPv6: no
├── Update period: every 24h0m0s
├── DNS filtering settings:
|   ├── Block malicious: yes
|   └── Block ads: no
├── Public nameserver CIDRs to consider as local: ignored because local nameservers are set
└── Local nameservers: 192.168.1.1:53`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settings := testCase.settings
			settings.setDefaults()

			s := settings.String()

			assert.Equal(t, testCase.s, s)
		})
	}
}
