package settings

import (
	"testing"

	"github.com/qdm12/gosettings/reader"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_ControlServer_read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		keyValues  []sourceKeyValue
		settings   ControlServer
		errMessage string
	}{
		"nothing_read": {
			keyValues: []sourceKeyValue{
				{key: "HTTP_CONTROL_SERVER_LOG"},
				{key: "HTTP_CONTROL_SERVER_ADDRESS"},
				{key: "HTTP_CONTROL_SERVER_AUTH_CONFIG_FILEPATH"},
				{key: "HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE"},
				{key: "HTTP_CONTROL_SERVER_CORS_ALLOWED_ORIGINS"},
			},
		},
		"auth_config_filepath_case_kept": {
			keyValues: []sourceKeyValue{
				{key: "HTTP_CONTROL_SERVER_LOG"},
				{key: "HTTP_CONTROL_SERVER_ADDRESS"},
				{key: "HTTP_CONTROL_SERVER_AUTH_CONFIG_FILEPATH", value: "/Config/Auth.toml"},
				{key: "HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE"},
				{key: "HTTP_CONTROL_SERVER_CORS_ALLOWED_ORIGINS"},
			},
			settings: ControlServer{AuthFilePath: "/Config/Auth.toml"},
		},
		"cors_allowed_origins": {
			keyValues: []sourceKeyValue{
				{key: "HTTP_CONTROL_SERVER_LOG"},
				{key: "HTTP_CONTROL_SERVER_ADDRESS"},
				{key: "HTTP_CONTROL_SERVER_AUTH_CONFIG_FILEPATH"},
				{key: "HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE"},
				{key: "HTTP_CONTROL_SERVER_CORS_ALLOWED_ORIGINS", value: "http://Dashboard.lan,https://home.lan:8443"},
			},
			settings: ControlServer{CORSAllowedOrigins: []string{"http://dashboard.lan", "https://home.lan:8443"}},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{newMockSource(ctrl, testCase.keyValues)},
			})

			var settings ControlServer
			err := settings.read(settingsReader)

			assert.Equal(t, testCase.settings, settings)
			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_validateCORSOrigin(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		origin     string
		errMessage string
	}{
		"any": {
			origin: "*",
		},
		"host": {
			origin: "http://dashboard.lan",
		},
		"ip_address_and_port": {
			origin: "https://192.168.1.10:8443",
		},
		"ipv6_address": {
			origin: "https://[2001:db8::1]",
		},
		"ipv6_address_and_port": {
			origin: "http://[::1]:3000",
		},
		"empty": {
			errMessage: "origin must be * or in the form scheme://host[:port]: \"\"",
		},
		"no_scheme": {
			origin:     "dashboard.lan",
			errMessage: "origin must be * or in the form scheme://host[:port]: \"dashboard.lan\"",
		},
		"trailing_slash": {
			origin:     "http://dashboard.lan/",
			errMessage: "origin must be * or in the form scheme://host[:port]: \"http://dashboard.lan/\"",
		},
		"leading_space": {
			origin:     " http://dashboard.lan",
			errMessage: "parsing origin: ",
		},
		"path": {
			origin:     "http://dashboard.lan/page",
			errMessage: "origin must be * or in the form scheme://host[:port]: ",
		},
		"user_information": {
			origin:     "http://user@dashboard.lan",
			errMessage: "origin must be * or in the form scheme://host[:port]: ",
		},
		"no_host": {
			origin:     "http://:8000",
			errMessage: "origin has no host: ",
		},
		"wildcard_subdomain": {
			origin:     "https://*.example.com",
			errMessage: "origin host cannot contain a wildcard: ",
		},
		"empty_port": {
			origin:     "http://dashboard.lan:",
			errMessage: "origin port is empty: ",
		},
		"zero_port": {
			origin:     "http://dashboard.lan:0",
			errMessage: "origin port cannot be 0: ",
		},
		"port_too_high": {
			origin:     "http://dashboard.lan:99999",
			errMessage: "parsing origin port: ",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := validateCORSOrigin(testCase.origin)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
