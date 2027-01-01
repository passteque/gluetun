package firewall

import (
	"context"
	"fmt"
	"strconv"
)

func (c *Config) SetAllowedPort(ctx context.Context, port uint16, intf string) (err error) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	if port == 0 {
		return nil
	}

	if !c.enabled {
		c.logger.Info("firewall disabled, only updating allowed ports internal state")
		existingInterfaces, ok := c.allowedInputPorts[port]
		if !ok {
			existingInterfaces = make(map[string]struct{})
		}
		existingInterfaces[intf] = struct{}{}
		c.allowedInputPorts[port] = existingInterfaces
		return nil
	}

	netInterfaces, has := c.allowedInputPorts[port]
	if !has {
		netInterfaces = make(map[string]struct{})
	} else if _, exists := netInterfaces[intf]; exists {
		return nil
	}

	c.logger.Info("setting allowed input port " + fmt.Sprint(port) + " through interface " + intf + "...")

	const remove = false
	if err := c.impl.AcceptInputToPort(ctx, intf, port, remove); err != nil {
		return fmt.Errorf("allowing input to port %d through interface %s: %w",
			port, intf, err)
	}
	netInterfaces[intf] = struct{}{}
	c.allowedInputPorts[port] = netInterfaces

	return nil
}

func (c *Config) RemoveAllowedPort(ctx context.Context, port uint16, intf string) (err error) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	if port == 0 {
		return nil
	}

	if !c.enabled {
		c.logger.Info("firewall disabled, only updating allowed ports internal list")
		c.deleteAllowedPort(port, intf)
		return nil
	}

	_, ok := c.allowedInputPorts[port][intf]
	if !ok {
		return nil
	}

	c.logger.Info("removing allowed port " + strconv.Itoa(int(port)) + " through interface " + intf + "...")

	const remove = true
	err = c.impl.AcceptInputToPort(ctx, intf, port, remove)
	if err != nil {
		return fmt.Errorf("removing allowed port %d on interface %s: %w",
			port, intf, err)
	}
	c.deleteAllowedPort(port, intf)

	return nil
}

// deleteAllowedPort removes the interface from the internal list of the port,
// and the port entry if this was its last interface.
func (c *Config) deleteAllowedPort(port uint16, intf string) {
	delete(c.allowedInputPorts[port], intf)
	if len(c.allowedInputPorts[port]) == 0 {
		delete(c.allowedInputPorts, port)
	}
}
