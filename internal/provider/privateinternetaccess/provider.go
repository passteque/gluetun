package privateinternetaccess

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/privateinternetaccess/updater"
	"github.com/qdm12/gluetun/internal/provider/utils"
	"github.com/qdm12/gluetun/internal/restrictednet"
)

type Provider struct {
	storage    common.Storage
	connPicker *utils.ConnectionPicker
	timeNow    func() time.Time
	warner     common.Warner
	common.Fetcher
	// allowAPIWithoutVPN is true if the provider API can be requested when the
	// VPN is not connected yet, to get dynamic information such as the default
	// OpenVPN ports. It is off by default to keep no networking possible
	// outside of the VPN tunnel.
	allowAPIWithoutVPN  bool
	restrictedNetClient RestrictedNetClient
	// apiDefaults holds the default OpenVPN ports resolved from the API, kept
	// until [Provider.apiDefaultsExpiry], the ports changing rarely and the API
	// being requested on every connection attempt otherwise.
	apiDefaults       utils.ConnectionDefaults
	apiDefaultsExpiry time.Time
	apiDefaultsMutex  sync.Mutex
	// Port forwarding
	portForwardPath string
	apiIP           netip.Addr
	serverName      string
	hostname        string
}

func New(storage common.Storage, timeNow func() time.Time,
	client *http.Client, warner common.Warner,
	restrictedNet *restrictednet.Client, allowAPIWithoutVPN bool,
) *Provider {
	const jsonPortForwardPath = "/gluetun/piaportforward.json"
	return &Provider{
		storage:             storage,
		timeNow:             timeNow,
		connPicker:          utils.NewConnectionPicker(),
		portForwardPath:     jsonPortForwardPath,
		Fetcher:             updater.New(client),
		warner:              warner,
		allowAPIWithoutVPN:  allowAPIWithoutVPN,
		restrictedNetClient: restrictedNet,
	}
}

func (p *Provider) Name() string {
	return providers.PrivateInternetAccess
}
