package settings

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/validate"
	"github.com/qdm12/gotree"
)

// PortForwarding contains settings for port forwarding.
type PortForwarding struct {
	// Enabled is true if port forwarding should be activated.
	// It cannot be nil for the internal state.
	Enabled *bool `json:"enabled"`
	// Implementation is set to specify which port forwarding code should be
	// used: the code of a VPN provider, for example for the custom provider
	// connecting to a VPN provider's server, or [constants.NATPMP] to ask the
	// VPN gateway for ports using NAT-PMP, whatever the VPN provider.
	// It defaults to the empty string, meaning the current provider
	// should be the one used for port forwarding.
	// It cannot be nil for the internal state.
	// Its JSON key is still "provider", as it was named before.
	Implementation *string `json:"provider"`
	// Filepath is the port forwarding status file path
	// to use. It can be the empty string to indicate not
	// to write to a file. It cannot be nil for the
	// internal state
	Filepath *string `json:"status_file_path"`
	// UpCommand is the command to use when the port forwarding is up.
	// It can be the empty string to indicate not to run a command.
	// It cannot be nil in the internal state.
	UpCommand *string `json:"up_command"`
	// DownCommand is the command to use after the port forwarding goes down.
	// It can be the empty string to indicate to NOT run a command.
	// It cannot be nil in the internal state.
	DownCommand *string `json:"down_command"`
	// ListeningPorts are the ports traffic would be redirected to from the
	// forwarded ports. The redirection is disabled if it is the slice [0],
	// which is its default as well. If set and not [0], its length must match
	// the PortsCount value, such that each forwarded port is redirected to
	// the corresponding listening port.
	ListeningPorts []uint16 `json:"listening_port"`
	// PortsCount is the number of ports to forward. It is optional for ProtonVPN
	// and NAT-PMP and be between 1 and 5. For other providers, it must be set to 1
	// if port forwarding is enabled.
	PortsCount uint16 `json:"ports_count"`
	// Username is only used for Private Internet Access port forwarding.
	Username string `json:"username"`
	// Password is only used for Private Internet Access port forwarding.
	Password string `json:"password"`
}

func (p PortForwarding) Validate(vpnProvider string) (err error) {
	if !*p.Enabled {
		return nil
	}

	// Validate the implementation set, or the current provider's one
	implementation := vpnProvider
	if *p.Implementation != "" {
		implementation = *p.Implementation
	}
	validImplementations := []string{
		constants.NATPMP,
		providers.PrivateInternetAccess,
		providers.Privatevpn,
		providers.Protonvpn,
	}
	if err = validate.IsOneOf(implementation, validImplementations...); err != nil {
		return fmt.Errorf("port forwarding cannot be enabled: %w", err)
	}

	// Validate Filepath
	if *p.Filepath != "" { // optional
		_, err := filepath.Abs(*p.Filepath)
		if err != nil {
			return fmt.Errorf("filepath is not valid: %w", err)
		}
	}

	switch implementation {
	case providers.PrivateInternetAccess:
		const maxPortsCount = 1
		switch {
		case p.PortsCount > maxPortsCount:
			return fmt.Errorf("ports count too high: %d > %d", p.PortsCount, maxPortsCount)
		case p.Username == "":
			return errors.New("port forwarding username is empty")
		case p.Password == "":
			return errors.New("port forwarding password is empty")
		}
	case constants.NATPMP, providers.Protonvpn:
		const maxPortsCount = 5
		if p.PortsCount > maxPortsCount {
			return fmt.Errorf("ports count too high: %d > %d", p.PortsCount, maxPortsCount)
		}
	default:
		const maxPortsCount = 1
		if p.PortsCount > maxPortsCount {
			return fmt.Errorf("ports count too high: %d > %d", p.PortsCount, maxPortsCount)
		}
	}

	if !slices.Equal(p.ListeningPorts, []uint16{0}) {
		switch {
		case len(p.ListeningPorts) != int(p.PortsCount):
			return fmt.Errorf("listening ports length must be equal to ports count: "+
				"%d != %d", len(p.ListeningPorts), p.PortsCount)
		case slices.Contains(p.ListeningPorts, 0):
			return fmt.Errorf("listening port cannot be 0: in %v", p.ListeningPorts)
		}
	}

	return nil
}

func (p *PortForwarding) Copy() (copied PortForwarding) {
	return PortForwarding{
		Enabled:        gosettings.CopyPointer(p.Enabled),
		Implementation: gosettings.CopyPointer(p.Implementation),
		Filepath:       gosettings.CopyPointer(p.Filepath),
		UpCommand:      gosettings.CopyPointer(p.UpCommand),
		DownCommand:    gosettings.CopyPointer(p.DownCommand),
		ListeningPorts: gosettings.CopySlice(p.ListeningPorts),
		PortsCount:     p.PortsCount,
		Username:       p.Username,
		Password:       p.Password,
	}
}

func (p *PortForwarding) OverrideWith(other PortForwarding) {
	p.Enabled = gosettings.OverrideWithPointer(p.Enabled, other.Enabled)
	p.Implementation = gosettings.OverrideWithPointer(p.Implementation, other.Implementation)
	p.Filepath = gosettings.OverrideWithPointer(p.Filepath, other.Filepath)
	p.UpCommand = gosettings.OverrideWithPointer(p.UpCommand, other.UpCommand)
	p.DownCommand = gosettings.OverrideWithPointer(p.DownCommand, other.DownCommand)
	p.ListeningPorts = gosettings.OverrideWithSlice(p.ListeningPorts, other.ListeningPorts)
	p.PortsCount = gosettings.OverrideWithComparable(p.PortsCount, other.PortsCount)
	p.Username = gosettings.OverrideWithComparable(p.Username, other.Username)
	p.Password = gosettings.OverrideWithComparable(p.Password, other.Password)
}

func (p *PortForwarding) setDefaults() {
	p.Enabled = gosettings.DefaultPointer(p.Enabled, false)
	p.Implementation = gosettings.DefaultPointer(p.Implementation, "")
	p.Filepath = gosettings.DefaultPointer(p.Filepath, "/tmp/gluetun/forwarded_port")
	p.UpCommand = gosettings.DefaultPointer(p.UpCommand, "")
	p.DownCommand = gosettings.DefaultPointer(p.DownCommand, "")
	p.ListeningPorts = gosettings.DefaultSlice(p.ListeningPorts, []uint16{0}) // disabled
	p.PortsCount = gosettings.DefaultComparable(p.PortsCount, 1)
}

func (p PortForwarding) String() string {
	return p.toLinesNode().String()
}

func (p PortForwarding) toLinesNode() (node *gotree.Node) {
	if !*p.Enabled {
		return nil
	}

	node = gotree.New("Automatic port forwarding settings:")

	node.Appendf("Number of ports to be forwarded: %d", p.PortsCount)

	if !slices.Equal(p.ListeningPorts, []uint16{0}) {
		redirNode := node.Appendf("Redirection for listening ports:")
		for i, port := range p.ListeningPorts {
			redirNode.Appendf("Port #%d -> %d", i+1, port)
		}
	}

	if *p.Implementation == "" {
		node.Appendf("Use port forwarding code for current provider")
	} else {
		node.Appendf("Implementation: %s", *p.Implementation)
	}

	filepath := *p.Filepath
	if filepath == "" {
		filepath = "[not set]"
	}
	node.Appendf("Forwarded port file path: %s", filepath)

	if *p.UpCommand != "" {
		node.Appendf("Forwarded port up command: %s", *p.UpCommand)
	}
	if *p.DownCommand != "" {
		node.Appendf("Forwarded port down command: %s", *p.DownCommand)
	}

	if p.Username != "" {
		credentialsNode := node.Appendf("Credentials:")
		credentialsNode.Appendf("Username: %s", p.Username)
		credentialsNode.Appendf("Password: %s", gosettings.ObfuscateKey(p.Password))
	}

	return node
}

func (p *PortForwarding) read(r *reader.Reader) (err error) {
	p.Enabled, err = r.BoolPtr("VPN_PORT_FORWARDING",
		reader.RetroKeys(
			"PORT_FORWARDING",
			"PRIVATE_INTERNET_ACCESS_VPN_PORT_FORWARDING",
		))
	if err != nil {
		return err
	}

	p.Implementation = r.Get("VPN_PORT_FORWARDING_IMPLEMENTATION",
		reader.RetroKeys("VPN_PORT_FORWARDING_PROVIDER"))

	p.Filepath = r.Get("VPN_PORT_FORWARDING_STATUS_FILE",
		reader.ForceLowercase(false),
		reader.RetroKeys(
			"PORT_FORWARDING_STATUS_FILE",
			"PRIVATE_INTERNET_ACCESS_VPN_PORT_FORWARDING_STATUS_FILE",
		))

	p.UpCommand = r.Get("VPN_PORT_FORWARDING_UP_COMMAND",
		reader.ForceLowercase(false))

	p.DownCommand = r.Get("VPN_PORT_FORWARDING_DOWN_COMMAND",
		reader.ForceLowercase(false))

	p.ListeningPorts, err = r.CSVUint16("VPN_PORT_FORWARDING_LISTENING_PORTS",
		reader.RetroKeys("VPN_PORT_FORWARDING_LISTENING_PORT"))
	if err != nil {
		return err
	}

	p.PortsCount, err = r.Uint16("VPN_PORT_FORWARDING_PORTS_COUNT")
	if err != nil {
		return err
	}

	usernameKeys := []string{"VPN_PORT_FORWARDING_USERNAME", "OPENVPN_USER", "USER"}
	for _, key := range usernameKeys {
		p.Username = r.String(key, reader.ForceLowercase(false))
		if p.Username != "" {
			break
		}
	}

	passwordKeys := []string{"VPN_PORT_FORWARDING_PASSWORD", "OPENVPN_PASSWORD", "PASSWORD"}
	for _, key := range passwordKeys {
		p.Password = r.String(key, reader.ForceLowercase(false))
		if p.Password != "" {
			break
		}
	}

	return nil
}
