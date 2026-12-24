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
