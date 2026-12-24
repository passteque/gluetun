package settings

import "strings"

// Retro-compatibility because SERVER_REGIONS changed to SERVER_COUNTRIES
// and SERVER_REGIONS is now the continent field for servers.
// TODO v4 remove.
func nordvpnRetroRegion(selection ServerSelection, validRegions, validCountries []string) (
	updatedSelection ServerSelection,
) {
	validRegionsMap := stringSliceToLowercaseMap(validRegions)
	validCountriesMap := stringSliceToLowercaseMap(validCountries)

	updatedSelection = selection.copy()
	updatedSelection.Regions = make([]string, 0, len(selection.Regions))
	for _, region := range selection.Regions {
		lowercaseRegion := strings.ToLower(region)
		_, isValid := validRegionsMap[lowercaseRegion]
		if isValid {
			updatedSelection.Regions = append(updatedSelection.Regions, region)
			continue
		}

		_, isValid = validCountriesMap[lowercaseRegion]
		if !isValid {
			// Region is not valid for the country or region
			// just leave it to the validation to fail it later
			continue
		}

		// Region is not valid for a region, but is a valid country
		// Handle retro-compatibility and transfer the value to the
		// country field.
		updatedSelection.Countries = append(updatedSelection.Countries, region)
	}

	return updatedSelection
}

func stringSliceToLowercaseMap(slice []string) (m map[string]struct{}) {
	m = make(map[string]struct{}, len(slice))
	for _, s := range slice {
		m[strings.ToLower(s)] = struct{}{}
	}
	return m
}
