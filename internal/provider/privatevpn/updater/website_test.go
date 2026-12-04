package updater

import (
	"os"
	"strings"
	"testing"

	"github.com/qdm12/gluetun/internal/constants"
	htmlutils "github.com/qdm12/gluetun/internal/updater/html"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

func Test_parseServerListTable(t *testing.T) {
	t.Parallel()

	rootNode := parseTestHTML(t, "testdata/index.html")

	servers, warnings, err := parseServerListTable(rootNode)
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Len(t, servers, 83)
}

func Test_parseServerListTable_hasValidServers(t *testing.T) {
	t.Parallel()

	rootNode := parseTestHTML(t, "testdata/index.html")

	servers, _, err := parseServerListTable(rootNode)
	require.NoError(t, err)

	testCases := map[string]struct {
		findByHostname string
		wantCountry    string
		wantCity       string
	}{
		"united_arab_emirates_dubai": {
			findByHostname: "ae-dub.pvdata.host",
			wantCountry:    "United Arab Emirates",
			wantCity:       "Dubai",
		},
		"australia_sydney": {
			findByHostname: "au-syd.pvdata.host",
			wantCountry:    "Australia",
			wantCity:       "Sydney",
		},
		"colombia_bogota": {
			findByHostname: "co-bog.pvdata.host",
			wantCountry:    "Colombia",
			wantCity:       "Bogotá",
		},
		"germany_frankfurt": {
			findByHostname: "de-fra.pvdata.host",
			wantCountry:    "Germany",
			wantCity:       "Frankfurt",
		},
		"isle_of_man_ballasalla": {
			findByHostname: "im-bal.pvdata.host",
			wantCountry:    "Isle of Man",
			wantCity:       "Ballasalla",
		},
		"new_zealand_auckland": {
			findByHostname: "nz-auc.pvdata.host",
			wantCountry:    "New Zealand",
			wantCity:       "Auckland",
		},
		"singapore_repeated_city": {
			findByHostname: "sg-sin.pvdata.host",
			wantCountry:    "Singapore",
			wantCity:       "Singapore",
		},
		"united_kingdom_london": {
			findByHostname: "uk-lon.pvdata.host",
			wantCountry:    "United Kingdom",
			wantCity:       "London",
		},
		"us_new_york": {
			findByHostname: "us-nyc.pvdata.host",
			wantCountry:    "United States",
			wantCity:       "New York",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := false
			for i := range servers {
				if servers[i].Hostname != testCase.findByHostname {
					continue
				}
				found = true
				assert.Equal(t, testCase.wantCountry, servers[i].Country, "country mismatch")
				assert.Equal(t, testCase.wantCity, servers[i].City, "city mismatch")
				assert.True(t, servers[i].TCP, "tcp support mismatch")
				assert.True(t, servers[i].UDP, "udp support mismatch")
				break
			}
			assert.True(t, found, "server with hostname %q not found", testCase.findByHostname)
		})
	}
}

func Test_parseServerListTable_noDeadServers(t *testing.T) {
	t.Parallel()

	rootNode := parseTestHTML(t, "testdata/index.html")

	servers, _, err := parseServerListTable(rootNode)
	require.NoError(t, err)

	// These are the dead hostnames that were in the old 2019 zip file
	deadHostnames := []string{
		"au-syd2.pvdata.host",
		"nl-ams2.pvdata.host",
		"uk-lon3.pvdata.host",
		"uk-lon5.pvdata.host",
		"uk-lon6.pvdata.host",
		"de-fra2.pvdata.host",
		"it-mil2.pvdata.host",
		"fr-par3.pvdata.host",
		"pl-war.pvdata.host",
		"us-nyc4.pvdata.host",
	}

	for _, deadHostname := range deadHostnames {
		t.Run("no_"+deadHostname, func(t *testing.T) {
			t.Parallel()

			for _, server := range servers {
				assert.NotEqual(t, deadHostname, server.Hostname,
					"dead hostname %q should not be in the server list", deadHostname)
			}
		})
	}
}

func Test_parseCountry(t *testing.T) {
	t.Parallel()

	countryCodes := constants.CountryCodes()

	testCases := map[string]struct {
		htmlInput   string
		wantCountry string
		warning     string
	}{
		"nextjs_optimized_src": {
			htmlInput: `<td><div class="flex items-center">` +
				`<img alt="Germany" src="/_next/image/?url=%2Fflags%2Fde.png&amp;w=48&amp;q=75"/>` +
				`Germany - Berlin</div></td>`,
			wantCountry: "Germany",
		},
		"plain_src": {
			htmlInput:   `<td><img src="/flags/de.png"/></td>`,
			wantCountry: "Germany",
		},
		"uppercase_country_code": {
			htmlInput:   `<td><img src="/flags/DE.png"/></td>`,
			wantCountry: "Germany",
		},
		"no_image": {
			htmlInput: `<td><div>Germany - Berlin</div></td>`,
			warning:   "country flag image not found",
		},
		"no_src_attribute": {
			htmlInput: `<td><img alt="Germany"/></td>`,
			warning:   `country flag not found in image src ""`,
		},
		"unrelated_src": {
			htmlInput: `<td><img src="/static/logo.png"/></td>`,
			warning:   `country flag not found in image src "/static/logo.png"`,
		},
		"no_png_extension": {
			htmlInput: `<td><img src="/flags/de.svg"/></td>`,
			warning:   `country flag has no .png extension in image src "/flags/de.svg"`,
		},
		"bad_country_code_length": {
			htmlInput: `<td><img src="/flags/deu.png"/></td>`,
			warning:   `bad country code "deu" in image src "/flags/deu.png"`,
		},
		"unknown_country_code": {
			htmlInput: `<td><img src="/flags/zz.png"/></td>`,
			warning:   `unknown country code "zz"`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			node := parseTestHTMLString(t, "<table><tr>"+testCase.htmlInput+"</tr></table>")
			tdNode := findTDNode(node)
			require.NotNil(t, tdNode, "td node not found")

			country, warning := parseCountry(tdNode, countryCodes)

			assert.Equal(t, testCase.warning, warning)
			if testCase.warning == "" {
				assert.Equal(t, testCase.wantCountry, country)
			}
		})
	}
}

func Test_parseCity(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		location string
		wantCity string
	}{
		"country_and_city": {
			location: "Germany - Frankfurt",
			wantCity: "Frankfurt",
		},
		"country_only": {
			location: "Singapore",
			wantCity: "",
		},
		"long_country_name": {
			location: "United States - New York",
			wantCity: "New York",
		},
		"extra_space_after_separator": {
			location: "South Korea -  Seoul",
			wantCity: "Seoul",
		},
		"accented_city": {
			location: "Switzerland - Zürich",
			wantCity: "Zürich",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			city := parseCity(testCase.location)

			assert.Equal(t, testCase.wantCity, city)
		})
	}
}

func Test_parseTunPorts(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		portsText string
		wantUDP   bool
		wantTCP   bool
	}{
		"udp_and_tcp": {
			portsText: "1194/443",
			wantUDP:   true,
			wantTCP:   true,
		},
		"udp_only": {
			portsText: "1194",
			wantUDP:   true,
			wantTCP:   false,
		},
		"whitespace": {
			portsText: " 1194 / 443 ",
			wantUDP:   true,
			wantTCP:   true,
		},
		"empty": {
			portsText: "",
			wantUDP:   false,
			wantTCP:   false,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			udp, tcp := parseTunPorts(testCase.portsText)

			assert.Equal(t, testCase.wantUDP, udp, "udp mismatch")
			assert.Equal(t, testCase.wantTCP, tcp, "tcp mismatch")
		})
	}
}

func Test_extractTextFromCell(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		htmlInput string
		wantText  string
	}{
		"simple_text": {
			htmlInput: "<table><tr><td><div><p>Germany - Frankfurt</p></div></td></tr></table>",
			wantText:  "Germany - Frankfurt",
		},
		"nested_divs": {
			htmlInput: "<table><tr><td>" +
				"<div class=\"intercom-interblocks-paragraph\">" +
				"<p>hostname.pvdata.host</p>" +
				"</div></td></tr></table>",
			wantText: "hostname.pvdata.host",
		},
		"whitespace_handling": {
			htmlInput: "<table><tr><td>   United Kingdom - London   </td></tr></table>",
			wantText:  "United Kingdom - London",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			node := parseTestHTMLString(t, testCase.htmlInput)
			tdNode := findTDNode(node)
			require.NotNil(t, tdNode, "td node not found")

			text := extractTextFromCell(tdNode)

			assert.Equal(t, testCase.wantText, text)
		})
	}
}

func parseTestHTML(t *testing.T, filepath string) *html.Node {
	t.Helper()

	content, err := os.ReadFile(filepath)
	require.NoError(t, err)

	return parseTestHTMLString(t, string(content))
}

func parseTestHTMLString(t *testing.T, htmlCode string) *html.Node {
	t.Helper()

	rootNode, err := html.Parse(strings.NewReader(htmlCode))
	require.NoError(t, err)

	return rootNode
}

func findTDNode(node *html.Node) *html.Node {
	return htmlutils.BFS(node, htmlutils.MatchData("td"))
}
