package settings

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/reader/sources/env"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_AmneziaWg_validate(t *testing.T) {
	t.Parallel()

	privateKeyBytes := generate32Bytes()
	base64Key := base64.StdEncoding.EncodeToString(privateKeyBytes)

	newSettings := func() AmneziaWg {
		settings := AmneziaWg{}
		settings.setDefaults("custom")
		settings.Wireguard.PrivateKey = new(base64.StdEncoding.EncodeToString(privateKeyBytes))
		settings.Wireguard.Addresses = []netip.Prefix{
			netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), 32),
		}
		return settings
	}

	testCases := map[string]struct {
		makeSettings func() AmneziaWg
		errMessage   string
	}{
		"valid_defaults": {
			makeSettings: newSettings,
		},
		"header_protection_key_invalid_encoding": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.HeaderProtectionKey = new("not-a-key!")
				return settings
			},
			errMessage: "illegal base64 data",
		},
		"header_protection_key_invalid_size": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.HeaderProtectionKey = new("abcd")
				return settings
			},
			errMessage: "header protection key: must be a 32-byte base64 encoded key: wgtypes: incorrect key size: 3",
		},
		"header_protection_key_hexadecimal": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.HeaderProtectionKey = new("a8e67cbcdda62b8a4bef0475b58eae237a0fe5a4bd745d201fc8cada53389c1d")
				return settings
			},
		},
		"header_protection_key_hexadecimal_invalid_size": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.HeaderProtectionKey = new("a8e67cbcdda62b8a")
				return settings
			},
			errMessage: "header protection key: must be a 32-byte base64 encoded key",
		},
		"header_protection_key_valid_base64": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.HeaderProtectionKey = new(base64Key)
				return settings
			},
		},
		"valid_v3_parameters": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.HeaderProtectionKey = new(base64Key)
				settings.ContentPaddingAddition = new([2]uint32{64, 128})
				settings.RekeyAfterTime = new([2]uint32{110, 126})
				settings.RekeyTimeout = new([2]uint32{5, 5})
				settings.RejectAfterTime = new([2]uint32{170, 182})
				settings.KeepaliveTimeout = new([2]uint32{12, 17})
				settings.MaxHandshakeAttempts = new([2]uint32{3, 3})
				return settings
			},
		},
		"persistent_keepalive_invalid_range": {
			makeSettings: func() AmneziaWg {
				settings := newSettings()
				settings.PersistentKeepaliveInterval = new([2]uint32{35, 25})
				return settings
			},
			errMessage: "persistent keepalive maximum 25 must be greater than or equal to minimum 35",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			settings := testCase.makeSettings()

			err := settings.validate("custom", true)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func Test_parseUint32Range(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		value      *string
		rangeValue *[2]uint32
		errMessage string
	}{
		"nil": {
			value: nil,
		},
		"single_number": {
			value:      new("42"),
			rangeValue: new([2]uint32{42, 42}),
		},
		"range": {
			value:      new("10-30"),
			rangeValue: new([2]uint32{10, 30}),
		},
		"max_uint32": {
			value:      new("4294967295"),
			rangeValue: new([2]uint32{4294967295, 4294967295}),
		},
		"zero": {
			value:      new("0"),
			rangeValue: new([2]uint32{0, 0}),
		},
		"minimum_too_large": {
			value:      new("4294967296"),
			errMessage: `minimum "4294967296" is not a valid 32 bits unsigned integer`,
		},
		"minimum_not_a_number": {
			value:      new("abc"),
			errMessage: `minimum "abc" is not a valid 32 bits unsigned integer`,
		},
		"maximum_not_a_number": {
			value:      new("10-abcd"),
			errMessage: `maximum "abcd" is not a valid 32 bits unsigned integer`,
		},
		"maximum_lower_than_minimum": {
			value:      new("30-10"),
			errMessage: "maximum 10 must be greater than or equal to minimum 30",
		},
		"too_many_fields": {
			value:      new("10-20-30"),
			errMessage: `"10-20-30" must be a number or a min-max pair of numbers`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rangeValue, err := parseUint32Range(testCase.value)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, testCase.rangeValue, rangeValue)
		})
	}
}

func Test_parsePersistentKeepaliveRange(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		value      *string
		rangeValue *[2]uint32
		errMessage string
	}{
		"nil": {
			value: nil,
		},
		"single_number": {
			value:      new("25"),
			rangeValue: new([2]uint32{25, 25}),
		},
		"range": {
			value:      new("25-35"),
			rangeValue: new([2]uint32{25, 35}),
		},
		"duration": {
			value:      new("25s"),
			rangeValue: new([2]uint32{25, 25}),
		},
		"duration_compound": {
			value:      new("1m30s"),
			rangeValue: new([2]uint32{90, 90}),
		},
		"duration_fraction_of_second": {
			value:      new("2500ms"),
			errMessage: "must be a whole number of seconds",
		},
		"duration_negative": {
			value:      new("-5s"),
			errMessage: "duration -5s is negative",
		},
		"duration_out_of_range": {
			value:      new("4294967296s"),
			errMessage: "exceeds 4294967295 seconds",
		},
		"not_a_number": {
			value:      new("abc"),
			errMessage: `minimum "abc" is not a valid 32 bits unsigned integer`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rangeValue, err := parsePersistentKeepaliveRange(testCase.value)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, testCase.rangeValue, rangeValue)
		})
	}
}

func Test_AmneziaWg_overrideWith(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		amneziaWg AmneziaWg
		other     AmneziaWg
		expected  AmneziaWg
	}{
		"nothing_to_override": {
			amneziaWg: amneziaWgFields(1),
			expected:  amneziaWgFields(1),
		},
		"all_fields_overridden": {
			amneziaWg: amneziaWgFields(1),
			other:     amneziaWgFields(2),
			expected:  amneziaWgFields(2),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			amneziaWg := testCase.amneziaWg
			amneziaWg.overrideWith(testCase.other)

			assert.Equal(t, testCase.expected, amneziaWg)
		})
	}
}

func Test_AmneziaWg_setDefaults(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		amneziaWg AmneziaWg
		expected  AmneziaWg
	}{
		"library_defaults": {
			amneziaWg: AmneziaWg{},
			expected:  expectedDefaults(new([2]uint32{})),
		},
		"user_values_are_kept": {
			amneziaWg: AmneziaWg{
				RekeyAfterTime:              new([2]uint32{200, 300}),
				PersistentKeepaliveInterval: new([2]uint32{25, 35}),
				RandomTrailers:              new(true),
			},
			expected: func() AmneziaWg {
				expected := expectedDefaults(new([2]uint32{25, 35}))
				expected.RekeyAfterTime = new([2]uint32{200, 300})
				expected.RandomTrailers = new(true)
				return expected
			}(),
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			amneziaWg := testCase.amneziaWg
			amneziaWg.setDefaults(providers.Custom)

			assert.Equal(t, testCase.expected, amneziaWg)
		})
	}
}

// amneziaWgFields returns AmneziaWG settings with every field derived from the
// provided number, so that overriding all of them can be checked at once.
func amneziaWgFields(number uint16) AmneziaWg {
	value := fmt.Sprintf("value-%d", number)
	return AmneziaWg{
		Wireguard:                   Wireguard{PrivateKey: new(value)},
		JunkPacketCount:             new(number),
		JunkPacketMin:               new(number + 1),
		JunkPacketMax:               new(number + 2),
		PaddingS1:                   new(number + 3),
		PaddingS2:                   new(number + 4),
		PaddingS3:                   new(number + 5),
		PaddingS4:                   new(number + 6),
		HeaderH1:                    new(value),
		HeaderH2:                    new(value),
		HeaderH3:                    new(value),
		HeaderH4:                    new(value),
		InitPacketI1:                new(value),
		InitPacketI2:                new(value),
		InitPacketI3:                new(value),
		InitPacketI4:                new(value),
		InitPacketI5:                new(value),
		HeaderProtectionKey:         new(value),
		ContentPaddingAddition:      new([2]uint32{uint32(number), uint32(number + 1)}),
		RekeyAfterTime:              new([2]uint32{uint32(number + 2), uint32(number + 3)}),
		RekeyTimeout:                new([2]uint32{uint32(number + 4), uint32(number + 5)}),
		RejectAfterTime:             new([2]uint32{uint32(number + 6), uint32(number + 7)}),
		KeepaliveTimeout:            new([2]uint32{uint32(number + 8), uint32(number + 9)}),
		MaxHandshakeAttempts:        new([2]uint32{uint32(number + 10), uint32(number + 11)}),
		PersistentKeepaliveInterval: new([2]uint32{uint32(number + 12), uint32(number + 13)}),
		RandomTrailers:              new(number%2 == 0),
		DisableCookies:              new(number%2 != 0),
	}
}

// expectedDefaults returns the AmneziaWg settings obtained from an empty
// configuration and the provided persistent keepalive interval range.
func expectedDefaults(persistentKeepaliveInterval *[2]uint32) AmneziaWg {
	return AmneziaWg{
		Wireguard: Wireguard{
			PrivateKey:                  new(""),
			PreSharedKey:                new(""),
			AllowedIPs:                  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			Interface:                   "wg0",
			PersistentKeepaliveInterval: new(time.Duration(0)),
			MTU:                         new(uint32(0)),
			Implementation:              "userspace",
			GSO:                         new(true),
		},
		JunkPacketCount:             new(uint16(0)),
		JunkPacketMin:               new(uint16(0)),
		JunkPacketMax:               new(uint16(0)),
		PaddingS1:                   new(uint16(0)),
		PaddingS2:                   new(uint16(0)),
		PaddingS3:                   new(uint16(0)),
		PaddingS4:                   new(uint16(0)),
		HeaderH1:                    new(""),
		HeaderH2:                    new(""),
		HeaderH3:                    new(""),
		HeaderH4:                    new(""),
		InitPacketI1:                new(""),
		InitPacketI2:                new(""),
		InitPacketI3:                new(""),
		InitPacketI4:                new(""),
		InitPacketI5:                new(""),
		HeaderProtectionKey:         new(""),
		ContentPaddingAddition:      new([2]uint32{}),
		RekeyAfterTime:              new([2]uint32{120, 120}),
		RekeyTimeout:                new([2]uint32{5, 5}),
		RejectAfterTime:             new([2]uint32{180, 180}),
		KeepaliveTimeout:            new([2]uint32{10, 10}),
		MaxHandshakeAttempts:        new([2]uint32{18, 18}),
		PersistentKeepaliveInterval: persistentKeepaliveInterval,
		RandomTrailers:              new(false),
		DisableCookies:              new(false),
	}
}

func Test_readAmneziaWGBool(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		input      string
		value      *bool
		errMessage string
	}{
		"unset": {},
		"zero":  {input: "0", value: new(false)},
		"one":   {input: "1", value: new(true)},
		"on":    {input: "on", value: new(true)},
		"off":   {input: "off", value: new(false)},
		"true":  {input: "true", value: new(true)},
		"false": {input: "false", value: new(false)},
		"invalid_value": {
			input:      "not_a_boolean",
			value:      new(false),
			errMessage: "AMNEZIAWG_RANDOM_TRAILERS",
		},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const key = "AMNEZIAWG_RANDOM_TRAILERS"
			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{env.New(env.Settings{
					Environ: []string{key + "=" + testCase.input},
				})},
			})
			value, err := readAmneziaWGBool(settingsReader, key)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.value, value)
		})
	}
}
