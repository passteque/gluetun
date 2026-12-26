package settings

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/qdm12/gluetun/internal/server/middlewares/auth"
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gotree"
)

// ControlServer contains settings to customize the control server operation.
type ControlServer struct {
	// Address is the listening address to use.
	// It cannot be nil in the internal state.
	Address *string
	// Log can be true or false to enable logging on requests.
	// It cannot be nil in the internal state.
	Log *bool
	// AuthFilePath is the path to the file containing the authentication
	// configuration for the middleware.
	// It cannot be empty in the internal state and defaults to
	// /gluetun/auth/config.toml.
	AuthFilePath string
	// AuthDefaultRole is a JSON encoded object defining the default role
	// that applies to all routes without a previously user-defined role assigned to.
	AuthDefaultRole string
	// CORSAllowedOrigins is the list of origins of web pages which are
	// allowed to use the control server from a browser, for example
	// "https://dashboard.lan:8443". It can contain "*" to allow every origin.
	// It defaults to the empty list, meaning no origin is allowed.
	CORSAllowedOrigins []string
}

func (c ControlServer) validate() (err error) {
	_, portStr, err := net.SplitHostPort(*c.Address)
	if err != nil {
		return fmt.Errorf("listening address is not valid: %w", err)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("listening port it not valid: %w", err)
	}

	uid := os.Getuid()
	const maxPrivilegedPort = 1023
	if uid != 0 && port != 0 && port <= maxPrivilegedPort {
		return fmt.Errorf("cannot use privileged port without running as root: %d when running with user ID %d", port, uid)
	}

	jsonDecoder := json.NewDecoder(bytes.NewBufferString(c.AuthDefaultRole))
	jsonDecoder.DisallowUnknownFields()
	var role auth.Role
	err = jsonDecoder.Decode(&role)
	if err != nil {
		return fmt.Errorf("default authentication role is not valid JSON: %w", err)
	}

	if role.Auth != "" {
		err = role.Validate()
		if err != nil {
			return fmt.Errorf("default authentication role is not valid: %w", err)
		}
	}

	for _, origin := range c.CORSAllowedOrigins {
		err = validateCORSOrigin(origin)
		if err != nil {
			return fmt.Errorf("CORS allowed origin is not valid: %w", err)
		}
	}

	return nil
}

func validateCORSOrigin(origin string) (err error) {
	if origin == "*" {
		return nil
	}

	originURL, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("parsing origin: %w", err)
	}

	// Browsers send only the scheme, host and port, so an origin with
	// anything else, such as a trailing slash, would never match.
	if originURL.Scheme == "" || originURL.Host == "" ||
		origin != originURL.Scheme+"://"+originURL.Host {
		return fmt.Errorf("origin must be * or in the form scheme://host[:port]: %q", origin)
	}

	hostname := originURL.Hostname()
	switch {
	case hostname == "":
		return fmt.Errorf("origin has no host: %q", origin)
	case strings.Contains(hostname, "*"):
		return fmt.Errorf("origin host cannot contain a wildcard: %q", origin)
	case strings.HasSuffix(originURL.Host, ":"):
		return fmt.Errorf("origin port is empty: %q", origin)
	case originURL.Port() == "":
		return nil
	}

	port, err := strconv.ParseUint(originURL.Port(), 10, 16)
	if err != nil {
		return fmt.Errorf("parsing origin port: %w", err)
	} else if port == 0 {
		return fmt.Errorf("origin port cannot be 0: %q", origin)
	}

	return nil
}

func (c *ControlServer) copy() (copied ControlServer) {
	return ControlServer{
		Address:            gosettings.CopyPointer(c.Address),
		Log:                gosettings.CopyPointer(c.Log),
		AuthFilePath:       c.AuthFilePath,
		AuthDefaultRole:    c.AuthDefaultRole,
		CORSAllowedOrigins: gosettings.CopySlice(c.CORSAllowedOrigins),
	}
}

// overrideWith overrides fields of the receiver
// settings object with any field set in the other
// settings.
func (c *ControlServer) overrideWith(other ControlServer) {
	c.Address = gosettings.OverrideWithPointer(c.Address, other.Address)
	c.Log = gosettings.OverrideWithPointer(c.Log, other.Log)
	c.AuthFilePath = gosettings.OverrideWithComparable(c.AuthFilePath, other.AuthFilePath)
	c.AuthDefaultRole = gosettings.OverrideWithComparable(c.AuthDefaultRole, other.AuthDefaultRole)
	c.CORSAllowedOrigins = gosettings.OverrideWithSlice(c.CORSAllowedOrigins, other.CORSAllowedOrigins)
}

func (c *ControlServer) setDefaults() {
	c.Address = gosettings.DefaultPointer(c.Address, ":8000")
	c.Log = gosettings.DefaultPointer(c.Log, true)
	c.AuthFilePath = gosettings.DefaultComparable(c.AuthFilePath, "/gluetun/auth/config.toml")
	c.AuthDefaultRole = gosettings.DefaultComparable(c.AuthDefaultRole, "{}")
	if c.AuthDefaultRole != "{}" {
		var role auth.Role
		_ = json.Unmarshal([]byte(c.AuthDefaultRole), &role)
		role.Name = "default"
		roleBytes, _ := json.Marshal(role) //nolint:errchkjson,gosec
		c.AuthDefaultRole = string(roleBytes)
	}
	c.CORSAllowedOrigins = gosettings.DefaultSlice(c.CORSAllowedOrigins, []string{})
}

func (c ControlServer) String() string {
	return c.toLinesNode().String()
}

func (c ControlServer) toLinesNode() (node *gotree.Node) {
	node = gotree.New("Control server settings:")
	node.Appendf("Listening address: %s", *c.Address)
	node.Appendf("Logging: %s", gosettings.BoolToYesNo(c.Log))
	node.Appendf("Authentication file path: %s", c.AuthFilePath)
	if c.AuthDefaultRole != "{}" {
		var role auth.Role
		_ = json.Unmarshal([]byte(c.AuthDefaultRole), &role)
		node.AppendNode(role.ToLinesNode())
	}
	if len(c.CORSAllowedOrigins) > 0 {
		originsNode := node.Append("CORS allowed origins:")
		for _, origin := range c.CORSAllowedOrigins {
			originsNode.Append(origin)
		}
	}
	return node
}

func (c *ControlServer) read(r *reader.Reader) (err error) {
	c.Log, err = r.BoolPtr("HTTP_CONTROL_SERVER_LOG")
	if err != nil {
		return err
	}

	c.Address = r.Get("HTTP_CONTROL_SERVER_ADDRESS")

	c.AuthFilePath = r.String("HTTP_CONTROL_SERVER_AUTH_CONFIG_FILEPATH", reader.ForceLowercase(false))
	c.AuthDefaultRole = r.String("HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE", reader.ForceLowercase(false))
	c.CORSAllowedOrigins = r.CSV("HTTP_CONTROL_SERVER_CORS_ALLOWED_ORIGINS")

	return nil
}
