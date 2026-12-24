package settings

import (
	"testing"

	"github.com/qdm12/gosettings/reader"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Updater_read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		keyValues  []sourceKeyValue
		settings   Updater
		errMessage string
	}{
		"nothing_read": {
			keyValues: []sourceKeyValue{
				{key: "UPDATER_PERIOD"},
				{key: "UPDATER_MIN_RATIO"},
				{key: "UPDATER_VPN_SERVICE_PROVIDERS"},
				{key: "UPDATER_PREFER_DIRECT_DOWNLOAD"},
				{key: "UPDATER_PROTONVPN_EMAIL"},
				{key: "UPDATER_PROTONVPN_USERNAME"},
				{key: "UPDATER_PROTONVPN_PASSWORD"},
				{key: "UPDATER_PROTONVPN_TOTP_SECRET"},
			},
		},
		"proton_password_case_kept": {
			keyValues: []sourceKeyValue{
				{key: "UPDATER_PERIOD"},
				{key: "UPDATER_MIN_RATIO"},
				{key: "UPDATER_VPN_SERVICE_PROVIDERS", value: "protonvpn"},
				{key: "UPDATER_PREFER_DIRECT_DOWNLOAD"},
				{key: "UPDATER_PROTONVPN_EMAIL", value: "user@proton.me"},
				{key: "UPDATER_PROTONVPN_PASSWORD", value: "MyPassWord"},
				{key: "UPDATER_PROTONVPN_TOTP_SECRET"},
			},
			settings: Updater{
				Providers:      []string{"protonvpn"},
				ProtonEmail:    new("user@proton.me"),
				ProtonPassword: new("MyPassWord"),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{newMockSource(ctrl, testCase.keyValues)},
			})

			var settings Updater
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
