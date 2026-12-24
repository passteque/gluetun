package settings

import (
	"testing"

	"github.com/qdm12/gosettings/reader"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

func Test_Storage_Read(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		keyValues  []sourceKeyValue
		settings   Storage
		errMessage string
	}{
		"nothing_read": {
			keyValues: []sourceKeyValue{
				{key: "STORAGE_FILEPATH"},
				{key: "STORAGE_SERVERS_ENABLED"},
				{key: "STORAGE_SERVERS_DIRECTORY_PATH"},
			},
		},
		"servers_directory_path_case_kept": {
			keyValues: []sourceKeyValue{
				{key: "STORAGE_FILEPATH"},
				{key: "STORAGE_SERVERS_ENABLED"},
				{key: "STORAGE_SERVERS_DIRECTORY_PATH", value: "/Data/Servers"},
			},
			settings: Storage{ServersPath: "/Data/Servers"},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			settingsReader := reader.New(reader.Settings{
				Sources: []reader.Source{newMockSource(ctrl, testCase.keyValues)},
			})

			var settings Storage
			err := settings.Read(settingsReader)

			assert.Equal(t, testCase.settings, settings)
			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
