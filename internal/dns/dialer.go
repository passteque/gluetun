package dns

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/qdm12/dns/v2/pkg/doh"
	"github.com/qdm12/dns/v2/pkg/dot"
	"github.com/qdm12/dns/v2/pkg/plain"
	"github.com/qdm12/dns/v2/pkg/provider"
	"github.com/qdm12/dns/v2/pkg/server"
	"github.com/qdm12/gluetun/internal/configuration/settings"
)

// renewableDialer is a dialer to the upstream resolvers which can drop all its
// connections, for when the VPN tunnel they went through is gone.
type renewableDialer struct {
	server.Dialer // only used for its methods other than Dial

	newDialer func() (server.Dialer, error)

	mutex   sync.Mutex
	current server.Dialer
	conns   map[*trackedConn]struct{}
}

func newRenewableDialer(newDialer func() (server.Dialer, error)) (*renewableDialer, error) {
	dialer, err := newDialer()
	if err != nil {
		return nil, err
	}
	return &renewableDialer{
		Dialer:    dialer,
		newDialer: newDialer,
		current:   dialer,
		conns:     make(map[*trackedConn]struct{}),
	}, nil
}

func (d *renewableDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mutex.Lock()
	dialer := d.current
	d.mutex.Unlock()

	conn, err := dialer.Dial(ctx, network, address)
	if err != nil || !dialer.ReusableConnsSupported() {
		return conn, err
	}

	tracked := &trackedConn{Conn: conn, dialer: d}
	d.mutex.Lock()
	d.conns[tracked] = struct{}{}
	d.mutex.Unlock()
	return tracked, nil
}

// renew closes the connections the DNS server keeps to reuse them, so it replaces
// them right away instead of waiting for a response which never comes. It also
// replaces the dialer, since the DNS over HTTPS one keeps its own connections.
func (d *renewableDialer) renew() error {
	dialer, err := d.newDialer()
	if err != nil {
		return err
	}

	d.mutex.Lock()
	d.current = dialer
	conns := d.conns
	d.conns = make(map[*trackedConn]struct{})
	d.mutex.Unlock()

	for conn := range conns {
		_ = conn.Conn.Close()
	}
	return nil
}

type trackedConn struct {
	net.Conn

	dialer *renewableDialer
}

func (c *trackedConn) Close() error {
	c.dialer.mutex.Lock()
	delete(c.dialer.conns, c)
	c.dialer.mutex.Unlock()
	return c.Conn.Close()
}

func buildDialer(userSettings settings.DNS, //nolint:ireturn // the type depends on the settings
	upstreamResolvers []provider.Provider) (
	dialer server.Dialer, err error,
) {
	ipVersion := "ipv4"
	if *userSettings.IPv6 {
		ipVersion = "ipv6"
	}

	switch userSettings.UpstreamType {
	case settings.DNSUpstreamTypeDot:
		dialerSettings := dot.Settings{
			UpstreamResolvers: upstreamResolvers,
			IPVersion:         ipVersion,
		}
		dialer, err = dot.New(dialerSettings)
		if err != nil {
			return nil, fmt.Errorf("creating DNS over TLS dialer: %w", err)
		}
	case settings.DNSUpstreamTypeDoh:
		dialerSettings := doh.Settings{
			UpstreamResolvers: upstreamResolvers,
			IPVersion:         ipVersion,
		}
		dialer, err = doh.New(dialerSettings)
		if err != nil {
			return nil, fmt.Errorf("creating DNS over HTTPS dialer: %w", err)
		}
	case settings.DNSUpstreamTypePlain:
		dialerSettings := plain.Settings{
			UpstreamResolvers: upstreamResolvers,
			IPVersion:         ipVersion,
		}
		dialer, err = plain.New(dialerSettings)
		if err != nil {
			return nil, fmt.Errorf("creating plain DNS dialer: %w", err)
		}
	default:
		panic("unknown upstream type: " + userSettings.UpstreamType)
	}
	return dialer, nil
}
