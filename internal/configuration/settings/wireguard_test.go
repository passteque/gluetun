package settings

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/stretchr/testify/assert"
)

func Test_Wireguard_validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings      Wireguard
		vpnProvider   string
		ipv6Supported bool
		amneziawg     bool
		errMessage    string
	}{
		"valid_settings": {
			settings: Wireguard{
				PrivateKey:                  new(strings.Repeat("A", 43) + "="), // 32 bytes once base64 decoded
				PreSharedKey:                new(""),
				Addresses:                   []netip.Prefix{netip.MustParsePrefix("10.5.0.2/32")},
				AllowedIPs:                  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				PersistentKeepaliveInterval: new(time.Duration(0)),
				Interface:                   "wg0",
				Implementation:              "auto",
			},
			vpnProvider: providers.Nordvpn,
		},
		"private_key_not_set": {
			settings: Wireguard{
				PrivateKey: new(""),
			},
			vpnProvider: providers.Nordvpn,
			errMessage:  "private key is not set",
		},
		"private_key_access_token_nordvpn": {
			settings: Wireguard{
				PrivateKey: new(strings.Repeat("a", 64)), // 48 bytes once base64 decoded
			},
			vpnProvider: providers.Nordvpn,
			errMessage: "private key is not valid: wgtypes: incorrect key size: 48 - " +
				"you might be using your access token instead of the Wireguard private key",
		},
		"private_key_access_token_mullvad": {
			settings: Wireguard{
				PrivateKey: new(strings.Repeat("a", 64)), // 48 bytes once base64 decoded
			},
			vpnProvider: providers.Mullvad,
			errMessage:  "private key is not valid: wgtypes: incorrect key size: 48",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := testCase.settings.validate(testCase.vpnProvider, testCase.ipv6Supported, testCase.amneziawg)

			if testCase.errMessage == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, testCase.errMessage)
		})
	}
}

func Test_Wireguard_setDefaults(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings    Wireguard
		vpnProvider string
		expected    Wireguard
	}{
		"nordvpn_default_address": {
			vpnProvider: providers.Nordvpn,
			expected: Wireguard{
				PrivateKey:   new(""),
				PreSharedKey: new(""),
				Addresses:    []netip.Prefix{netip.MustParsePrefix("10.5.0.2/32")},
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				},
				Interface:                   "wg0",
				PersistentKeepaliveInterval: new(time.Duration(0)),
				MTU:                         new(uint32(0)),
				Implementation:              "auto",
				GSO:                         new(true),
			},
		},
		"nordvpn_user_addresses_kept": {
			settings: Wireguard{
				Addresses: []netip.Prefix{netip.MustParsePrefix("1.2.3.4/32")},
			},
			vpnProvider: providers.Nordvpn,
			expected: Wireguard{
				PrivateKey:   new(""),
				PreSharedKey: new(""),
				Addresses:    []netip.Prefix{netip.MustParsePrefix("1.2.3.4/32")},
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				},
				Interface:                   "wg0",
				PersistentKeepaliveInterval: new(time.Duration(0)),
				MTU:                         new(uint32(0)),
				Implementation:              "auto",
				GSO:                         new(true),
			},
		},
		"protonvpn_default_addresses": {
			vpnProvider: providers.Protonvpn,
			expected: Wireguard{
				PrivateKey:   new(""),
				PreSharedKey: new(""),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("10.2.0.2/32"),
					netip.MustParsePrefix("2a07:b944::2:2/128"),
				},
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				},
				Interface:                   "wg0",
				PersistentKeepaliveInterval: new(time.Duration(0)),
				MTU:                         new(uint32(0)),
				Implementation:              "auto",
				GSO:                         new(true),
			},
		},
		"protonvpn_user_addresses_kept": {
			settings: Wireguard{
				Addresses: []netip.Prefix{netip.MustParsePrefix("1.2.3.4/32")},
			},
			vpnProvider: providers.Protonvpn,
			expected: Wireguard{
				PrivateKey:   new(""),
				PreSharedKey: new(""),
				Addresses:    []netip.Prefix{netip.MustParsePrefix("1.2.3.4/32")},
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				},
				Interface:                   "wg0",
				PersistentKeepaliveInterval: new(time.Duration(0)),
				MTU:                         new(uint32(0)),
				Implementation:              "auto",
				GSO:                         new(true),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settings := testCase.settings
			settings.setDefaults(testCase.vpnProvider)

			assert.Equal(t, testCase.expected, settings)
		})
	}
}

func Test_parsePersistentKeepaliveInterval(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		value      *string
		interval   *time.Duration
		errMessage string
	}{
		"not_set": {},
		"duration": {
			value:    new("1m30s"),
			interval: new(90 * time.Second),
		},
		"zero": {
			value:    new("0"),
			interval: new(time.Duration(0)),
		},
		"seconds": {
			value:    new("25"),
			interval: new(25 * time.Second),
		},
		"off": {
			value:    new("off"),
			interval: new(time.Duration(0)),
		},
		"seconds_too_large": {
			value:      new("65536"),
			errMessage: "parsing duration: time: missing unit in duration",
		},
		"invalid": {
			value:      new("abc"),
			errMessage: "parsing duration: time: invalid duration",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			interval, err := parsePersistentKeepaliveInterval(testCase.value)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.interval, interval)
		})
	}
}
