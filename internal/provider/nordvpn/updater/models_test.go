package updater

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_serversData_countryToRegion(t *testing.T) {
	t.Parallel()

	const groupsJSON = `[
		{"id": 11, "identifier": "legacy_standard", "title": "Standard VPN servers",
			"type": {"identifier": "legacy_group_category"}},
		{"id": 19, "identifier": "europe", "title": "Europe",
			"type": {"identifier": "regions"}},
		{"id": 21, "identifier": "the_americas", "title": "The Americas",
			"type": {"identifier": "regions"}},
		{"id": 23, "identifier": "asia_pacific", "title": "Asia Pacific",
			"type": {"identifier": "regions"}}
	]`
	const locationsJSON = `[
		{"id": 45, "country": {"name": "United Kingdom", "city": {"name": "London"}}},
		{"id": 305, "country": {"name": "United States", "city": {"name": "New Jersey"}}},
		{"id": 4079, "country": {"name": "Brazil", "city": {"name": "São Paulo"}}}
	]`

	testCases := map[string]struct {
		serversJSON string
		expected    map[string]string
	}{
		"one_server_per_country": {
			serversJSON: `[
				{"location_ids": [45], "group_ids": [11, 19]},
				{"location_ids": [305], "group_ids": [11, 21]}
			]`,
			expected: map[string]string{
				"United Kingdom": "Europe",
				"United States":  "The Americas",
			},
		},
		"majority region wins": {
			serversJSON: `[
				{"location_ids": [45], "group_ids": [11, 19]},
				{"location_ids": [45], "group_ids": [11, 19]},
				{"location_ids": [45], "group_ids": [11, 23]}
			]`,
			expected: map[string]string{"United Kingdom": "Europe"},
		},
		"tie broken alphabetically": {
			serversJSON: `[
				{"location_ids": [305], "group_ids": [11, 21]},
				{"location_ids": [305], "group_ids": [11, 23]}
			]`,
			expected: map[string]string{"United States": "Asia Pacific"},
		},
		"country without any region group server": {
			serversJSON: `[{"location_ids": [4079], "group_ids": [11]}]`,
			expected:    map[string]string{},
		},
		"server without location id ignored": {
			serversJSON: `[{"group_ids": [11, 19]}]`,
			expected:    map[string]string{},
		},
		"unknown location id ignored": {
			serversJSON: `[{"location_ids": [99999], "group_ids": [11, 19]}]`,
			expected:    map[string]string{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dataJSON := `{"groups": ` + groupsJSON +
				`, "locations": ` + locationsJSON +
				`, "servers": ` + testCase.serversJSON + `}`
			var data serversData
			err := json.Unmarshal([]byte(dataJSON), &data)
			require.NoError(t, err)

			groups, _, locations, _ := data.idToData()

			countryToRegion := data.countryToRegion(groups, locations)

			assert.Equal(t, testCase.expected, countryToRegion)
		})
	}
}
