package protonvpn

import (
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/openvpn"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
)

func Test_Provider_OpenVPNConfig(t *testing.T) {
	t.Parallel()

	const caCertificate = "MIIFnTCCA4WgAwIBAgIUCI574SM3Lyh47GyNl0WAOYrqb5QwDQYJKoZIhvcNAQELBQAwXjELMAkGA1UEBhMCQ0gxHzAdBgNVBAoMFlByb3RvbiBUZWNobm9sb2dpZXMgQUcxEjAQBgNVBAsMCVByb3RvblZQTjEaMBgGA1UEAwwRUHJvdG9uVlBOIFJvb3QgQ0EwHhcNMTkxMDE3MDgwNjQxWhcNMzkxMDEyMDgwNjQxWjBeMQswCQYDVQQGEwJDSDEfMB0GA1UECgwWUHJvdG9uIFRlY2hub2xvZ2llcyBBRzESMBAGA1UECwwJUHJvdG9uVlBOMRowGAYDVQQDDBFQcm90b25WUE4gUm9vdCBDQTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAMkUT7zMUS5C+NjQ7YoGpVFlfbN9HFgG4JiKfHB8QxnPPRgyTi0zVOAj1ImsRilauY8Ddm5dQtd8qcApoz6oCx5cFiiSQG2uyhS/59Zl5wqIkw1o+CgwZgeWkq04lcrxhhfPgJZRFjrYVezy/Z2Ssd18s3/FFNQ+2iV1KC2Kz8eSPr50u+l9vEKsKiNGkJTdlWjoDKZM2C15i/h8Smi+PdJlx7WMTtYoVC1Fzq0raCPDQl18kspu11b6d8ECPWghKcDIIKuA0r0nGqF1GvH1AmbC/xUaNrKgz9AfioZLMP/l22tVG3KKM1ku0eYHX7NzNHgkM2JKnBBannImQQBGTAcvvUlnfF3AHx4vzx7HahpBz8ebThx2uv+vzu8lCVEcKjQObGwLbAONJN2enug8hwSSZQv7tz7onDQWlYh0El5fnkrEQGbukNnSyOqTwfobvBllIPzBqdO38eZFA0YTlH9plYjIjPjGl931lFAA3G9t0x7nxAauLXN5QVp1yoF1tzXc5kN0SFAasM9VtVEOSMaGHLKhF+IMyVX8h5IuIRC8u5O672r7cHS+Dtx87LjxypqNhmbf1TWyLJSoh0qYhMr+BbO7+N6zKRIZPI5bMXc8Be2pQwbSA4ZrDvSjFC9yDXmSuZTyVo6Bqi/KCUZeaXKof68oNxVYeGowNeQdg/znAgMBAAGjUzBRMB0GA1UdDgQWBBR44WtTuEKCaPPUltYEHZoyhJo+4TAfBgNVHSMEGDAWgBR44WtTuEKCaPPUltYEHZoyhJo+4TAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4ICAQBBmzCQlHxOJ6izys3TVpaze+rUkA9GejgsB2DZXIcm4Lj/SNzQsPlZRu4S0IZV253dbE1DoWlHanw5lnXwx8iU82X7jdm/5uZOwj2NqSqTbTn0WLAC6khEKKe5bPTf18UOcwN82Le3AnkwcNAaBO5/TzFQVgnVedXr2g6rmpp9gdedeEl9acB7xqfYfkrmijqYMm+xeG2rXaanch3HjweMDuZdT/Ub5G6oir0KowftlA1ytjXRg+X+yWymTpF/zGLYfSodWWjMKhpzZtRJZ+9B0pWXUyY7SuCj5T5SMIAux3NQQ46wSbHRolIlwh7zD7kBgkyLe7ByLvGFKa2Vw4PuWjqYwrRbFjb2+EKAwPu6VTWz/QQTU8oJewGFipw94Bi61zuaPvF1qZCHgYhVojRy6KcqncX2Hx9hjfVxspBZDrVH6uofCmd99GmVu+qizybWQTrPaubfc/a2jJIbXc2bRQjYj/qmjE3hTlmO3k7VEP6i8CLhEl+dX75aZw9StkqjdpIApYwX6XNDqVuGzfeTXXclk4N4aDPwPFM/Yo/eKnvlNlKbljWdMYkfx8r37aOHpchH34cv0Jb5Im+1H07ywnshXNfUhRazOpubJRHnbjDuBwWS1/Vwp5AJ+QHsPXhJdl3qHc1szJZVJb3VyAWvG/bWApKfFuZX18tiI4N0EA==" //nolint:lll

	const staticKey = "6acef03f62675b4b1bbd03e53b187727423cea742242106cb2916a8a4c8297563d22c7e5cef430b1103c6f66eb1fc5b375a672f158e2e2e936c3faa48b035a6de17beaac23b5f03b10b868d53d03521d8ba115059da777a60cbfd7b2c9c5747278a15b8f6e68a3ef7fd583ec9f398c8bd4735dab40cbd1e3c62a822e97489186c30a0b48c7c38ea32ceb056d3fa5a710e10ccc7a0ddb363b08c3d2777a3395e10c0b6080f56309192ab5aacd4b45f55da61fc77af39bd81a19218a79762c33862df55785075f37d8c71dc8a42097ee43344739a0dd48d03025b0450cf1fb5e8caeb893d9a96d1f15519bb3c4dcb40ee316672ea16c012664f8a9f11255518deb" //nolint:lll

	testCases := map[string]struct {
		protocol string
		lines    []string
	}{
		"tcp": {
			protocol: constants.TCP,
			lines: []string{
				"client",
				"nobind",
				"tls-exit",
				"auth-nocache",
				"mute-replay-warnings",
				"suppress-timestamps",
				"hand-window 20",
				"dev tun0",
				"verb 1",
				"auth-retry none",
				"proto tcp-client",
				"remote 192.0.2.1 443",
				"auth-user-pass " + openvpn.AuthConf,
				"pull-filter ignore \"auth-token\"",
				"key-direction 1",
				"reneg-sec 0",
				"remote-cert-tls server",
				"data-ciphers-fallback aes-256-gcm",
				"data-ciphers aes-256-gcm",
				"auth sha512",
				"tun-mtu-extra 32",
				"mssfix 1450",
				"pull-filter ignore \"tun-ipv6\"",
				"pull-filter ignore \"route-ipv6\"",
				"pull-filter ignore \"ifconfig-ipv6\"",
				"<ca>",
				"-----BEGIN CERTIFICATE-----",
				caCertificate,
				"-----END CERTIFICATE-----",
				"</ca>",
				"<tls-crypt>",
				"-----BEGIN OpenVPN Static key V1-----",
				staticKey,
				"-----END OpenVPN Static key V1-----",
				"</tls-crypt>",
				"",
			},
		},
		"udp": {
			protocol: constants.UDP,
			lines: []string{
				"client",
				"nobind",
				"tls-exit",
				"auth-nocache",
				"mute-replay-warnings",
				"suppress-timestamps",
				"hand-window 20",
				"dev tun0",
				"verb 1",
				"auth-retry none",
				"proto udp",
				"remote 192.0.2.1 443",
				"auth-user-pass " + openvpn.AuthConf,
				"pull-filter ignore \"auth-token\"",
				"key-direction 1",
				"reneg-sec 0",
				"remote-cert-tls server",
				"data-ciphers-fallback aes-256-gcm",
				"data-ciphers aes-256-gcm",
				"auth sha512",
				"tun-mtu-extra 32",
				"mssfix 1450",
				"explicit-exit-notify",
				"fast-io",
				"pull-filter ignore \"tun-ipv6\"",
				"pull-filter ignore \"route-ipv6\"",
				"pull-filter ignore \"ifconfig-ipv6\"",
				"<ca>",
				"-----BEGIN CERTIFICATE-----",
				caCertificate,
				"-----END CERTIFICATE-----",
				"</ca>",
				"<tls-crypt>",
				"-----BEGIN OpenVPN Static key V1-----",
				staticKey,
				"-----END OpenVPN Static key V1-----",
				"</tls-crypt>",
				"",
			},
		},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			provider := &Provider{}
			openvpnSettings := settings.OpenVPN{User: new("user")}.WithDefaults(providers.Protonvpn)
			connection := models.Connection{IP: netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: testCase.protocol}

			lines := provider.OpenVPNConfig(connection, openvpnSettings, false)

			assert.Equal(t, testCase.lines, lines)
		})
	}
}
