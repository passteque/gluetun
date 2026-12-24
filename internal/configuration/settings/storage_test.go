package settings

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gosettings/reader"
	"github.com/stretchr/testify/assert"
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
			},
		},
		"filepath_case_kept": {
			keyValues: []sourceKeyValue{
				{key: "STORAGE_FILEPATH", value: "/Data/Servers.json"},
			},
			settings: Storage{Filepath: new("/Data/Servers.json")},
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
