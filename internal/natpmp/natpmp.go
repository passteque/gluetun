package natpmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

// Client is a NAT-PMP protocol client.
//
// All its requests share a single UDP connection to the gateway, serialized
// one after the other, as asked by
// https://www.ietf.org/rfc/rfc6886.html#section-3.1
// A connection per request would instead be closed at the end of each request,
// and the operating system would reuse the ephemeral source port for the next
// request, which would then receive the late duplicate responses of the
// previous request, see https://github.com/qdm12/gluetun/issues/3569
//
// Close has to be called when the client is not used anymore, to close the
// underlying UDP connection.
type Client struct {
	vpnInterface              string
	logger                    Logger
	serverPort                uint16
	initialConnectionDuration time.Duration
	maxRetries                uint

	// mutex guards all the fields below. It is held for the whole duration
	// of a request, to serialize them.
	mutex      sync.Mutex
	gateway    netip.Addr
	connection *net.UDPConn
	closed     bool
}

// New creates a new NAT-PMP client sending its requests through the VPN
// interface given if possible, whatever the routing rules are for the gateway.
func New(vpnInterface string, logger Logger) (client *Client) {
	const natpmpPort = 5351

	// Parameters described in https://www.ietf.org/rfc/rfc6886.html#section-3.1
	const initialConnectionDuration = 250 * time.Millisecond
	const maxTries = 9 // 64 seconds
	return &Client{
		vpnInterface:              vpnInterface,
		logger:                    logger,
		serverPort:                natpmpPort,
		initialConnectionDuration: initialConnectionDuration,
		maxRetries:                maxTries,
	}
}

// Close closes the UDP connection to the gateway, if any has been opened.
// It is safe to call it more than once, but the client cannot be used after it.
func (c *Client) Close() (err error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true

	return c.closeConnection()
}

// connectionFor returns the UDP connection to the gateway, opening one the
// first time it is needed, and replacing it when the gateway has changed.
// The caller has to hold the mutex.
func (c *Client) connectionFor(ctx context.Context, gateway netip.Addr) (connection *net.UDPConn, err error) {
	if c.closed {
		return nil, errors.New("client is closed")
	}

	if c.connection != nil && c.gateway != gateway {
		// The gateway changed, the connection to the previous one is useless.
		if err := c.closeConnection(); err != nil {
			return nil, fmt.Errorf("closing connection to previous gateway: %w", err)
		}
	}

	if c.connection == nil {
		dialer := net.Dialer{
			Control: func(_, _ string, rawConnection syscall.RawConn) error {
				return c.bindControl(rawConnection)
			},
		}
		gatewayAddress := netip.AddrPortFrom(gateway, c.serverPort)
		connection, err = dialer.DialUDP(ctx, "udp", netip.AddrPort{}, gatewayAddress)
		if err != nil {
			return nil, fmt.Errorf("dialing udp: %w", err)
		}
		c.connection = connection
		c.gateway = gateway
	}

	return c.connection, nil
}

// bindControl binds the socket of the raw connection to the VPN interface.
// On failure the connection is still established, it just is not bound to the
// VPN interface and uses whatever the routing table specifies, which is enough
// as long as the gateway is not in an outbound subnet.
func (c *Client) bindControl(rawConnection syscall.RawConn) error {
	if c.vpnInterface == "" {
		// No interface to bind to, the routing rules apply.
		return nil
	}
	err := bindToInterface(rawConnection, c.vpnInterface)
	if err != nil {
		message := fmt.Sprintf("binding to VPN interface %s failed: %s", c.vpnInterface, err)
		if errors.Is(err, os.ErrPermission) {
			message += ": you can try adding NET_RAW capability to resolve this"
		}
		c.logger.Warn(message)
	}
	return nil
}

// closeConnection closes the UDP connection if there is one, and drops it.
// The caller has to hold the mutex.
func (c *Client) closeConnection() (err error) {
	c.gateway = netip.Addr{}

	if c.connection == nil {
		return nil
	}

	connection := c.connection
	c.connection = nil
	return connection.Close()
}
