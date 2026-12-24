package settings

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gosettings/reader"
	"github.com/stretchr/testify/assert"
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
			},
		},
		"auth_config_filepath_case_kept": {
			keyValues: []sourceKeyValue{
				{key: "HTTP_CONTROL_SERVER_LOG"},
				{key: "HTTP_CONTROL_SERVER_ADDRESS"},
				{key: "HTTP_CONTROL_SERVER_AUTH_CONFIG_FILEPATH", value: "/Config/Auth.toml"},
				{key: "HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE"},
			},
			settings: ControlServer{AuthFilePath: "/Config/Auth.toml"},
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
