package updater

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/qdm12/gluetun/internal/provider/common"
	htmlutils "github.com/qdm12/gluetun/internal/updater/html"
	"golang.org/x/net/html"
)

func fetchLocations(ctx context.Context, client *http.Client,
	warner common.Warner,
) (locations []location, err error) {
	const url = "https://www.vpnsecure.me/locations/"
	rootNode, err := htmlutils.Fetch(ctx, client, url)
	if err != nil {
		return nil, fmt.Errorf("fetching HTML code: %w", err)
	}

	locations, warnings, err := parseHTML(rootNode)
	for _, warning := range warnings {
		warner.Warn(warning)
	}
	if err != nil {
		return nil, fmt.Errorf("parsing HTML code: %w", err)
	}

	return locations, nil
}

// location is a country entry of the locations page.
// The page states how many servers a country has without naming them,
// hence the serverCount field instead of a list of hostnames.
type location struct {
	country     string
	code        string
	serverCount int
	// cities is empty when the page does not state any city,
	// and has a single element when all servers of the country
	// are located in the same city.
	cities []string
}

// city returns the city name shared by all the servers of the location, or an
// empty string when they are spread over multiple cities, since the page does
// not associate servers with cities.
func (l location) city() string {
	if len(l.cities) != 1 {
		return ""
	}
	return l.cities[0]
}

// hostname returns the hostname of the server of the location having the given
// number. Every country is numbered from 1 since the website was redesigned, and
// the hostnames suffixed with 0 (eg ca0.isponeder.com) are left over from the
// servers of the previous generation, numbered from 0 and decommissioned since.
func (l location) hostname(number int) string {
	return fmt.Sprintf("%s%d.isponeder.com", l.code, number)
}

func parseHTML(rootNode *html.Node) (locations []location,
	warnings []string, err error,
) {
	// Find the list containing all the countries, searching with BFS.
	listNode := htmlutils.BFS(rootNode, htmlutils.MatchID("loc-grid"))
	if listNode == nil {
		return nil, nil, htmlutils.WrapError(errors.New("HTML locations list not found"), rootNode)
	}

	for _, locationNode := range htmlutils.DirectChildren(listNode, htmlutils.MatchData("li")) {
		if !htmlutils.HasClassStrings(locationNode, "loc") {
			continue
		}

		loc, warning := parseLocationNode(locationNode)
		if warning != "" {
			warnings = append(warnings, warning)
			continue
		}

		locations = append(locations, loc)
	}

	return locations, warnings, nil
}

var (
	countryCodePattern = regexp.MustCompile(`^[a-z]{2}$`)
	serverCountPattern = regexp.MustCompile(`^(\d+) server`)
	citiesLabelPattern = regexp.MustCompile(`(?i)^(?:city|cities)\s*:\s*`)
)

func parseLocationNode(node *html.Node) (loc location, warning string) {
	loc.code = strings.ToLower(htmlutils.Attribute(node, "data-cc"))
	if !countryCodePattern.MatchString(loc.code) {
		return location{}, htmlutils.WrapWarning("country code not found", node)
	}

	h3Node := htmlutils.BFS(node, htmlutils.MatchData("h3"))
	if h3Node == nil {
		return location{}, htmlutils.WrapWarning("country not found", node)
	}
	const minCountryNameBytes = 2 // bytes
	loc.country = strings.TrimSpace(getTextContent(h3Node))
	if len(loc.country) < minCountryNameBytes {
		return location{}, htmlutils.WrapWarning("country not found", node)
	}

	countNode := htmlutils.BFS(node, func(node *html.Node) bool {
		return node != nil && node.Data == "span" &&
			htmlutils.HasClassStrings(node, "n")
	})
	if countNode == nil {
		return location{}, htmlutils.WrapWarning(
			fmt.Sprintf("server count not found for country %s", loc.country), node)
	}
	const minCountSubmatches = 2
	matches := serverCountPattern.FindStringSubmatch(strings.TrimSpace(getTextContent(countNode)))
	if len(matches) != minCountSubmatches {
		return location{}, htmlutils.WrapWarning(
			fmt.Sprintf("server count not found for country %s", loc.country), node)
	}
	const maxServerCount = 100
	serverCount, err := strconv.Atoi(matches[1])
	if err != nil || serverCount < 1 || serverCount > maxServerCount {
		return location{}, htmlutils.WrapWarning(
			fmt.Sprintf("invalid server count for country %s", loc.country), node)
	}
	loc.serverCount = serverCount

	loc.cities = findCities(node)

	return loc, ""
}

func findCities(node *html.Node) (cities []string) {
	citiesNode := htmlutils.BFS(node, func(node *html.Node) bool {
		return node != nil && node.Data == "p" &&
			htmlutils.HasClassStrings(node, "loc-cities")
	})
	if citiesNode == nil {
		return nil
	}

	// The <b>City:</b> / <b>Cities:</b> label is an element node,
	// so it is already excluded from the text content.
	text := citiesLabelPattern.ReplaceAllString(strings.TrimSpace(getTextContent(citiesNode)), "")

	for _, city := range strings.Split(text, ",") {
		city = strings.TrimSpace(city)
		if city != "" {
			cities = append(cities, city)
		}
	}

	return cities
}

func getTextContent(node *html.Node) string {
	var sb strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.TextNode {
			sb.WriteString(child.Data)
		}
	}
	return sb.String()
}
