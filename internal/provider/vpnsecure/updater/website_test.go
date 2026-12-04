package updater

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/qdm12/gluetun/internal/provider/common"
	htmlutils "github.com/qdm12/gluetun/internal/updater/html"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

type roundTripFunc func(r *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func Test_fetchLocations(t *testing.T) {
	t.Parallel()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	testCases := map[string]struct {
		ctx            context.Context
		responseStatus int
		responseBody   io.ReadCloser
		locations      []location
		errMessage     string
	}{
		"context_canceled": {
			ctx:        canceledCtx,
			errMessage: `fetching HTML code: Get "https://www.vpnsecure.me/locations/": context canceled`,
		},
		"success_with_testdata": {
			ctx:            context.Background(),
			responseStatus: http.StatusOK,
			responseBody: io.NopCloser(strings.NewReader(locationHTML(`
				<li class="loc" data-cc="au" data-r="ap" data-st="0">
					<div class="loc-top">
						<img src="/img/flags/au.svg" alt="" loading="lazy">
						<h3>Australia</h3>
						<span class="n">1 server</span>
					</div>
					<p class="loc-cities"><b>City:</b> Sydney</p>
				</li>`))),
			locations: []location{
				{
					country:     "Australia",
					code:        "au",
					serverCount: 1,
					cities:      []string{"Sydney"},
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			client := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					assert.Equal(t, http.MethodGet, r.Method)
					assert.Equal(t, "https://www.vpnsecure.me/locations/", r.URL.String())

					ctxErr := r.Context().Err()
					if ctxErr != nil {
						return nil, ctxErr
					}

					return &http.Response{
						StatusCode: testCase.responseStatus,
						Status:     http.StatusText(testCase.responseStatus),
						Body:       testCase.responseBody,
					}, nil
				}),
			}

			warner := common.NewMockWarner(ctrl)

			locations, err := fetchLocations(testCase.ctx, client, warner)

			if testCase.errMessage != "" {
				assert.EqualError(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, testCase.locations, locations)
		})
	}
}

func Test_parseHTML(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		rootNode    *html.Node
		locations   []location
		warnings    []string
		errMessage  string
		locationLen int
	}{
		"empty_html": {
			rootNode:   parseTestHTML(t, ""),
			errMessage: `HTML locations list not found: in HTML code: <html><head></head><body></body></html>`,
		},
		"missing_locations_list": {
			rootNode:   parseTestHTML(t, `<div id="other"></div>`),
			errMessage: "HTML locations list not found",
		},
		"single_server_country": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="au">
					<div class="loc-top"><h3>Australia</h3><span class="n">1 server</span></div>
					<p class="loc-cities"><b>City:</b> Sydney</p>
				</li>`)),
			locations: []location{
				{
					country:     "Australia",
					code:        "au",
					serverCount: 1,
					cities:      []string{"Sydney"},
				},
			},
		},
		"multi_server_multi_city_country": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="de">
					<div class="loc-top"><h3>Germany</h3><span class="n">2 servers</span></div>
					<p class="loc-cities"><b>Cities:</b> Frankfurt, Limburg</p>
				</li>`)),
			locations: []location{
				{
					country:     "Germany",
					code:        "de",
					serverCount: 2,
					cities:      []string{"Frankfurt", "Limburg"},
				},
			},
		},
		"country_without_cities": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="ch">
					<div class="loc-top"><h3>Switzerland</h3><span class="n">1 server</span></div>
				</li>`)),
			locations: []location{
				{country: "Switzerland", code: "ch", serverCount: 1},
			},
		},
		"list_item_without_loc_class_is_ignored": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="other" data-cc="de">
					<div class="loc-top"><h3>Germany</h3><span class="n">1 server</span></div>
				</li>`)),
		},
		"country_without_country_code_is_skipped": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc">
					<div class="loc-top"><h3>Germany</h3><span class="n">1 server</span></div>
				</li>`)),
			warnings: []string{"country code not found"},
		},
		"country_without_h3_is_skipped": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="de">
					<div class="loc-top"><span class="n">1 server</span></div>
				</li>`)),
			warnings: []string{"country not found"},
		},
		"country_without_server_count_is_skipped": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="de">
					<div class="loc-top"><h3>Germany</h3></div>
				</li>`)),
			warnings: []string{"server count not found for country Germany"},
		},
		"country_with_unparsable_server_count_is_skipped": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="de">
					<div class="loc-top"><h3>Germany</h3><span class="n">many</span></div>
				</li>`)),
			warnings: []string{"server count not found for country Germany"},
		},
		"country_with_too_high_server_count_is_skipped": {
			rootNode: parseTestHTML(t, locationHTML(
				`<li class="loc" data-cc="de">
					<div class="loc-top"><h3>Germany</h3><span class="n">999 servers</span></div>
				</li>`)),
			warnings: []string{"invalid server count for country Germany"},
		},
		"real_world_testdata": {
			rootNode:    parseTestDataIndexHTML(t),
			locationLen: 24,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			locations, warnings, err := parseHTML(testCase.rootNode)

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}

			if testCase.locationLen == 0 {
				assert.Equal(t, testCase.locations, locations)
			} else {
				// Only the shape matters for the real world test data: the page lists
				// 24 countries for a total of 58 servers.
				require.Len(t, locations, testCase.locationLen)
				assert.Equal(t, 58, sumServerCount(locations))
			}

			if len(testCase.warnings) == 0 {
				assert.Empty(t, warnings)
			} else {
				require.Len(t, warnings, len(testCase.warnings))
				for i, warning := range warnings {
					assert.Contains(t, warning, testCase.warnings[i])
				}
			}
		})
	}
}

func Test_location_city(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		location location
		city     string
	}{
		"no_city":  {location: location{country: "Germany", code: "de"}},
		"one_city": {location: location{cities: []string{"Sydney"}}, city: "Sydney"},
		"two_cities": {
			location: location{cities: []string{"Frankfurt", "Limburg"}},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			city := testCase.location.city()

			assert.Equal(t, testCase.city, city)
		})
	}
}

func Test_location_hostname(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		code     string
		number   int
		hostname string
	}{
		"zero_indexed":  {code: "ca", number: 0, hostname: "ca0.isponeder.com"},
		"first_server":  {code: "au", number: 1, hostname: "au1.isponeder.com"},
		"double_digits": {code: "us", number: 17, hostname: "us17.isponeder.com"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loc := location{code: testCase.code}
			hostname := loc.hostname(testCase.number)

			assert.Equal(t, testCase.hostname, hostname)
		})
	}
}

func Test_findCities(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		nodeHTML string
		cities   []string
	}{
		"no_cities_paragraph": {
			nodeHTML: `<li class="loc"></li>`,
		},
		"single_city": {
			nodeHTML: `<li class="loc"><p class="loc-cities"><b>City:</b> Sydney</p></li>`,
			cities:   []string{"Sydney"},
		},
		"multiple_cities": {
			nodeHTML: `<li class="loc"><p class="loc-cities"><b>Cities:</b> London, Erith, Bexleyheath</p></li>`,
			cities:   []string{"London", "Erith", "Bexleyheath"},
		},
		"label_not_in_bold_element": {
			nodeHTML: `<li class="loc"><p class="loc-cities">Cities: Warsaw</p></li>`,
			cities:   []string{"Warsaw"},
		},
		"empty_cities": {
			nodeHTML: `<li class="loc"><p class="loc-cities"><b>Cities:</b></p></li>`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			node := parseTestHTML(t, testCase.nodeHTML)
			liNode := htmlutils.BFS(node, func(node *html.Node) bool {
				return node != nil && node.Data == "li"
			})
			require.NotNil(t, liNode)

			cities := findCities(liNode)

			assert.Equal(t, testCase.cities, cities)
		})
	}
}

func sumServerCount(locations []location) (serverCount int) {
	for _, loc := range locations {
		serverCount += loc.serverCount
	}
	return serverCount
}

func locationHTML(locationsInnerHTML string) string {
	return `<ul class="loc-grid" id="loc-grid">` + locationsInnerHTML + `</ul>`
}
