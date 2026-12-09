package updater

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
	"github.com/qdm12/gluetun/internal/models"
	htmlutils "github.com/qdm12/gluetun/internal/updater/html"
	"golang.org/x/net/html"
)

func fetchServersFromWebsite(ctx context.Context, client *http.Client) (
	servers []models.Server, warnings []string, err error,
) {
	const url = "https://privatevpn.com/serverlist/"
	rootNode, err := htmlutils.Fetch(ctx, client, url)
	if err != nil {
		return nil, nil, fmt.Errorf("fetching HTML code: %w", err)
	}

	servers, warnings, err = parseServerListTable(rootNode)
	if err != nil {
		return nil, warnings, fmt.Errorf("parsing HTML code: %w", err)
	}

	return servers, warnings, nil
}

func parseServerListTable(rootNode *html.Node) (
	servers []models.Server, warnings []string, err error,
) {
	tableNode := htmlutils.BFS(rootNode, htmlutils.MatchData("table"))
	if tableNode == nil {
		return nil, nil, htmlutils.WrapError(errors.New("server list table not found"), rootNode)
	}

	tbodyNode := htmlutils.DirectChild(tableNode, htmlutils.MatchData("tbody"))
	if tbodyNode == nil {
		return nil, nil, htmlutils.WrapError(errors.New("table body not found"), tableNode)
	}

	countryCodes := constants.CountryCodes()
	trNodes := htmlutils.DirectChildren(tbodyNode, htmlutils.MatchData("tr"))
	for _, trNode := range trNodes {
		server, warning := parseServerRow(trNode, countryCodes)
		if warning != "" {
			warnings = append(warnings, warning)
			continue
		}
		servers = append(servers, server)
	}

	return servers, warnings, nil
}

func parseServerRow(trNode *html.Node, countryCodes map[string]string) (
	server models.Server, warning string,
) {
	const expectedCellCount = 6
	tdNodes := htmlutils.DirectChildren(trNode, htmlutils.MatchData("td"))
	if len(tdNodes) != expectedCellCount {
		return models.Server{}, htmlutils.WrapWarning(
			fmt.Sprintf("expected %d cells in row", expectedCellCount), trNode)
	}

	locationNode := tdNodes[0]
	country, warning := parseCountry(locationNode, countryCodes)
	if warning != "" {
		return models.Server{}, htmlutils.WrapWarning(warning, trNode)
	}
	city := parseCity(extractTextFromCell(locationNode))

	const hostnameCellIndex = 1
	hostname := extractTextFromCell(tdNodes[hostnameCellIndex])
	if hostname == "" {
		return models.Server{}, htmlutils.WrapWarning("empty hostname cell", trNode)
	}

	// The OpenVPN-TUN column holds the UDP and TCP ports, for example "1194/443".
	const tunPortsCellIndex = 3
	udp, tcp := parseTunPorts(extractTextFromCell(tdNodes[tunPortsCellIndex]))
	if !udp && !tcp {
		return models.Server{}, htmlutils.WrapWarning("no OpenVPN TUN port in row", trNode)
	}

	return models.Server{
		VPN:      vpn.OpenVPN,
		Country:  country,
		City:     city,
		Hostname: hostname,
		TCP:      tcp,
		UDP:      udp,
	}, ""
}

// parseCountry returns the country name of the row, obtained from the ISO 3166-1
// alpha-2 code of the flag image displayed next to the location text.
func parseCountry(locationNode *html.Node, countryCodes map[string]string) (
	country string, warning string,
) {
	imgNode := htmlutils.BFS(locationNode, htmlutils.MatchData("img"))
	if imgNode == nil {
		return "", "country flag image not found"
	}

	const escapedSlash = "%2F"
	src := htmlutils.Attribute(imgNode, "src")
	src = strings.ReplaceAll(src, escapedSlash, "/")

	const flagMarker = "/flags/"
	index := strings.LastIndex(src, flagMarker)
	if index == -1 {
		return "", fmt.Sprintf("country flag not found in image src %q", src)
	}
	flag := src[index+len(flagMarker):]

	countryCode, _, found := strings.Cut(flag, ".png")
	if !found {
		return "", fmt.Sprintf("country flag has no .png extension in image src %q", src)
	}

	const countryCodeLength = 2
	if len(countryCode) != countryCodeLength {
		return "", fmt.Sprintf("bad country code %q in image src %q", countryCode, src)
	}

	country, ok := countryCodes[strings.ToLower(countryCode)]
	if !ok {
		return "", fmt.Sprintf("unknown country code %q", countryCode)
	}

	return country, ""
}

// parseCity returns the city part of a "Country - City" location text.
// The city is empty when the location text only contains the country.
func parseCity(location string) (city string) {
	const separator = " - "
	_, city, found := strings.Cut(location, separator)
	if !found {
		return ""
	}

	return strings.TrimSpace(city)
}

// parseTunPorts parses the "OpenVPN-TUN-UDP/TCP" table column,
// which lists the UDP port followed by the TCP port, for example "1194/443".
func parseTunPorts(portsText string) (udp, tcp bool) {
	udpText, tcpText, _ := strings.Cut(portsText, "/")
	udp = strings.TrimSpace(udpText) != ""
	tcp = strings.TrimSpace(tcpText) != ""

	return udp, tcp
}

func extractTextFromCell(tdNode *html.Node) string {
	var stringBuilder strings.Builder
	extractText(tdNode, &stringBuilder)

	return strings.TrimSpace(stringBuilder.String())
}

func extractText(node *html.Node, stringBuilder *strings.Builder) {
	if node.Type == html.TextNode {
		stringBuilder.WriteString(node.Data)
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		extractText(child, stringBuilder)
	}
}
