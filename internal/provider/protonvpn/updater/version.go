package updater

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// aptIndexURL is the Debian package index of the stable apt repository of
// Proton, which publishes the Linux VPN client for Debian based systems.
// The index lists every published version of each package.
const aptIndexURL = "https://repo.protonvpn.com/debian/dists/stable/main/binary-amd64/Packages"

// clientVersionPackage is the package whose published version the official
// Linux VPN client sends to the VPN API gateway, in the x-pm-appversion
// header. The gateway rejects clients older than a given version with error
// code 5003, which is why the published version is read at runtime rather
// than hardcoded.
const clientVersionPackage = "python3-proton-vpn-api-core"

// clientVersionPattern matches the semantic version at the beginning of a
// Debian version string, which can carry an epoch prefix (1:6.2.0) or a
// revision suffix (6.2.0-1).
var clientVersionPattern = regexp.MustCompile(`^(?:\d+:)?(\d+)\.(\d+)\.(\d+)`)

// fetchLinuxClientVersion returns the highest published version of
// [clientVersionPackage] in the apt package index at url, for example 6.2.0.
func fetchLinuxClientVersion(ctx context.Context, httpClient *http.Client, url string) (
	version string, err error,
) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("creating http request: %w", err)
	}

	response, err := httpClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("doing http request: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", fmt.Errorf("reading apt package index: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("getting apt package index: %w", buildError(response.StatusCode, body))
	}

	version, err = parseLatestClientVersion(bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("parsing apt package index: %w", err)
	}
	if version == "" {
		return "", fmt.Errorf("no version found for package %s in apt package index",
			clientVersionPackage)
	}
	return version, nil
}

// parseLatestClientVersion reads a Debian package index and returns the
// highest version of [clientVersionPackage], or an empty string when the
// package is not listed.
func parseLatestClientVersion(index io.Reader) (version string, err error) {
	var (
		highestParts [3]int
		packageName  string
		scanner      = bufio.NewScanner(index)
	)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "Package: "):
			packageName = strings.TrimPrefix(line, "Package: ")
		case strings.HasPrefix(line, "Version: ") && packageName == clientVersionPackage:
			packageName = ""
			parts, ok := semverParts(strings.TrimPrefix(line, "Version: "))
			if !ok {
				continue
			}
			if version == "" || slices.Compare(highestParts[:], parts[:]) < 0 {
				highestParts = parts
				version = fmt.Sprintf("%d.%d.%d", parts[0], parts[1], parts[2])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scanning index: %w", err)
	}
	return version, nil
}

// semverParts returns the major, minor and patch numbers of a Debian version
// string, and reports false when it does not start with a semantic version.
func semverParts(debianVersion string) (parts [3]int, ok bool) {
	match := clientVersionPattern.FindStringSubmatch(debianVersion)
	if match == nil {
		return parts, false
	}
	for i := range parts {
		part, err := strconv.Atoi(match[i+1])
		if err != nil {
			return [3]int{}, false
		}
		parts[i] = part
	}
	return parts, true
}
