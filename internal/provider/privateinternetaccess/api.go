package privateinternetaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

const (
	// apiHostname is the host of the private internet access API, used to
	// open a restricted network route when the VPN is not connected.
	apiHostname = "serverlist.piaservers.net:443"
	// apiURL serves the list of regions, servers and port groups.
	apiURL = "https://serverlist.piaservers.net/vpninfo/servers/v7"
	// apiRequestTimeout bounds the API request made when the VPN is not
	// connected, since no other networking is allowed at this point.
	apiRequestTimeout = 10 * time.Second
	// apiDefaultsTTL is how long the resolved default ports are kept in memory,
	// the ports changing rarely and the API being requested on every connection
	// attempt otherwise.
	apiDefaultsTTL = 24 * time.Hour
)

type apiPortGroups struct {
	UDP []apiPortGroup `json:"ovpnudp"`
	TCP []apiPortGroup `json:"ovpntcp"`
}

type apiPortGroup struct {
	Name  string   `json:"name"`
	Ports []uint16 `json:"ports"`
}

type apiServersListReponse struct {
	Groups apiPortGroups `json:"groups"`
}

// apiConnectionDefaults returns the default OpenVPN ports served by the private
// internet access API. The built-in preferred ports are kept when the API serves
// them, otherwise the highest served port is used.
func (p *Provider) apiConnectionDefaults(ctx context.Context, preferred utils.ConnectionDefaults) (
	defaults utils.ConnectionDefaults, err error,
) {
	defaults, ok := p.cachedAPIDefaults()
	if ok {
		return defaults, nil
	}

	payload, err := getServersList(ctx, p.restrictedNetClient, p.warner)
	if err != nil {
		return defaults, err
	}

	var apiResp apiServersListReponse
	if err := json.Unmarshal(payload, &apiResp); err != nil {
		return defaults, fmt.Errorf("decoding api response body: %w", err)
	}

	udpPort, err := selectPort(apiResp.Groups.UDP, preferred.OpenVPNUDPPort)
	if err != nil {
		return defaults, fmt.Errorf("selecting default udp port from api: %w", err)
	}

	tcpPort, err := selectPort(apiResp.Groups.TCP, preferred.OpenVPNTCPPort)
	if err != nil {
		return defaults, fmt.Errorf("selecting default tcp port from api: %w", err)
	}

	const wireguardPort = 0 // PIA does not support WireGuard for now
	defaults = utils.NewConnectionDefaults(tcpPort, udpPort, wireguardPort)
	p.setAPIDefaults(defaults)

	return defaults, nil
}

// selectPort returns the preferred port when the API groups serve it, otherwise
// the highest served port, since private internet access keeps retiring the
// lowest ports of its legacy servers.
func selectPort(groups []apiPortGroup, preferredPort uint16) (port uint16, err error) {
	var highestPort uint16
	for _, group := range groups {
		for _, port := range group.Ports {
			if port == preferredPort {
				return preferredPort, nil
			}
			if port > highestPort {
				highestPort = port
			}
		}
	}

	if highestPort == 0 {
		return 0, errors.New("no port found in api port groups")
	}
	return highestPort, nil
}

// getServersList returns the private internet access servers list API data, without
// its trailing key/signature line.
func getServersList(ctx context.Context, restrictedNetClient RestrictedNetClient,
	warner common.Warner,
) (data []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, apiRequestTimeout)
	defer cancel()

	client, cleanup, err := restrictedNetClient.OpenHTTPSByHostname(ctx, apiHostname)
	if err != nil {
		return nil, fmt.Errorf("opening route to api host: %w", err)
	}
	defer func() {
		errCleanup := cleanup()
		if errCleanup != nil {
			warner.Warn("failed to clean up restricted https connection: " + errCleanup.Error())
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating api request: %w", err)
	}

	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		errClose := response.Body.Close()
		if errClose != nil {
			warner.Warn("closing PIA API response body: " + errClose.Error())
		}
	}()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status code %d", response.StatusCode)
	}

	data, err = io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("reading api response body: %w", err)
	}

	// remove key/signature at the bottom
	i := bytes.IndexRune(data, '\n')
	if i >= 0 {
		data = data[:i]
	}

	return data, nil
}

// cachedAPIDefaults returns the default ports resolved from a previous API
// request, and false when there is no entry or it has expired.
func (p *Provider) cachedAPIDefaults() (defaults utils.ConnectionDefaults, ok bool) {
	p.apiDefaultsMutex.Lock()
	defer p.apiDefaultsMutex.Unlock()

	if p.apiDefaultsExpiry.IsZero() || p.timeNow().After(p.apiDefaultsExpiry) {
		return utils.ConnectionDefaults{}, false
	}

	return p.apiDefaults, true
}

func (p *Provider) setAPIDefaults(defaults utils.ConnectionDefaults) {
	p.apiDefaultsMutex.Lock()
	defer p.apiDefaultsMutex.Unlock()

	p.apiDefaults = defaults
	p.apiDefaultsExpiry = p.timeNow().Add(apiDefaultsTTL)
}
