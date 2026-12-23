package settings

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_nordvpnRetroRegion(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		selection         ServerSelection
		validRegions      []string
		validCountries    []string
		expectedSelection ServerSelection
	}{
		"lowercase_region": {
			selection:      ServerSelection{Regions: []string{"europe"}},
			validRegions:   []string{"Europe", "The Americas"},
			validCountries: []string{"Germany", "United States"},
			expectedSelection: ServerSelection{
				Regions: []string{"europe"},
			},
		},
		"lowercase_country": {
			selection:      ServerSelection{Regions: []string{"germany"}},
			validRegions:   []string{"Europe", "The Americas"},
			validCountries: []string{"Germany", "United States"},
			expectedSelection: ServerSelection{
				Regions:   []string{},
				Countries: []string{"germany"},
			},
		},
		"lowercase_region_and_country": {
			selection:      ServerSelection{Regions: []string{"the americas", "germany"}},
			validRegions:   []string{"Europe", "The Americas"},
			validCountries: []string{"Germany", "United States"},
			expectedSelection: ServerSelection{
				Regions:   []string{"the americas"},
				Countries: []string{"germany"},
			},
		},
		"lowercase_country_added_to_countries": {
			selection: ServerSelection{
				Regions:   []string{"germany"},
				Countries: []string{"united states"},
			},
			validRegions:   []string{"Europe", "The Americas"},
			validCountries: []string{"Germany", "United States"},
			expectedSelection: ServerSelection{
				Regions:   []string{},
				Countries: []string{"united states", "germany"},
			},
		},
		"region_with_original_case": {
			selection:      ServerSelection{Regions: []string{"Europe"}},
			validRegions:   []string{"Europe", "The Americas"},
			validCountries: []string{"Germany", "United States"},
			expectedSelection: ServerSelection{
				Regions: []string{"Europe"},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			selection := nordvpnRetroRegion(testCase.selection,
				testCase.validRegions, testCase.validCountries)

			assert.Equal(t, testCase.expectedSelection, selection)
		})
	}
}
