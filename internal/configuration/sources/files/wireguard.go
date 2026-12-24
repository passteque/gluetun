package files

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/qdm12/gosettings"
	"gopkg.in/ini.v1"
)

func (s *Source) lazyLoadWireguardConf() WireguardConfig {
	if s.cached.wireguardLoaded {
		return s.cached.wireguardConf
	}

	s.cached.wireguardLoaded = true
	var err error
	s.cached.wireguardConf, err = ParseWireguardConf(filepath.Join(s.rootDirectory, "wireguard", "wg0.conf"))
	if err != nil {
		s.warner.Warnf("skipping Wireguard config: %s", err)
	}
	return s.cached.wireguardConf
}

type WireguardConfig struct {
	PrivateKey          *string
	PreSharedKey        *string
	Addresses           *string
	PublicKey           *string
	EndpointIP          *string
	EndpointPort        *string
	AllowedIPs          *string
	PersistentKeepalive *string
}

var regexINISectionNotExist = regexp.MustCompile(`^section ".+" does not exist$`)

func ParseWireguardConf(path string) (config WireguardConfig, err error) {
	iniFile, err := ini.InsensitiveLoad(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return WireguardConfig{}, nil
		}
		return WireguardConfig{}, fmt.Errorf("loading ini from reader: %w", err)
	}

	interfaceSection, err := iniFile.GetSection("Interface")
	if err == nil {
		parseWireguardInterfaceSection(interfaceSection, &config)
	} else if !regexINISectionNotExist.MatchString(err.Error()) {
		// can never happen
		return WireguardConfig{}, fmt.Errorf("getting interface section: %w", err)
	}

	peerSection, err := iniFile.GetSection("Peer")
	if err == nil {
		parseWireguardPeerSection(peerSection, &config)
	} else if !regexINISectionNotExist.MatchString(err.Error()) {
		// can never happen
		return WireguardConfig{}, fmt.Errorf("getting peer section: %w", err)
	}

	repeatedKeysFile, err := ini.LoadSources(ini.LoadOptions{
		Insensitive:            true,
		AllowShadows:           true, // keep all the values of a repeated key
		AllowNonUniqueSections: true, // do not mix the values of multiple peers
	}, path)
	if err != nil {
		return WireguardConfig{}, fmt.Errorf("loading ini with repeated keys from reader: %w", err)
	}
	config.Addresses = gosettings.OverrideWithPointer(config.Addresses,
		getRepeatedINIKey(repeatedKeysFile, "Interface", "Address"))
	config.AllowedIPs = gosettings.OverrideWithPointer(config.AllowedIPs,
		getRepeatedINIKey(repeatedKeysFile, "Peer", "AllowedIPs"))

	return config, nil
}

func parseWireguardInterfaceSection(interfaceSection *ini.Section, config *WireguardConfig) {
	config.PrivateKey = getINIKeyFromSection(interfaceSection, "PrivateKey")
	config.Addresses = getINIKeyFromSection(interfaceSection, "Address")
}

func parseWireguardPeerSection(peerSection *ini.Section, config *WireguardConfig) {
	config.PreSharedKey = getINIKeyFromSection(peerSection, "PresharedKey")
	config.PublicKey = getINIKeyFromSection(peerSection, "PublicKey")
	config.AllowedIPs = getINIKeyFromSection(peerSection, "AllowedIPs")
	config.PersistentKeepalive = getINIKeyFromSection(peerSection, "PersistentKeepalive")
	endpoint := getINIKeyFromSection(peerSection, "Endpoint")
	if endpoint != nil {
		host, port, err := net.SplitHostPort(*endpoint)
		if err == nil {
			config.EndpointIP = &host
			config.EndpointPort = &port
		} else {
			config.EndpointIP = endpoint
		}
	}
}

var regexINIKeyNotExist = regexp.MustCompile(`key ".*" does not exist$`)

func getINIKeyFromSection(section *ini.Section, key string) (value *string) {
	iniKey, err := section.GetKey(key)
	if err != nil {
		if regexINIKeyNotExist.MatchString(err.Error()) {
			return nil
		}
		// can never happen
		panic(fmt.Sprintf("getting key %q: %s", key, err))
	}
	value = new(string)
	*value = iniKey.String()
	return value
}

// getRepeatedINIKey returns the comma separated values of a key repeated on multiple
// lines, from the last section containing it, or nil if the key is not repeated.
func getRepeatedINIKey(file *ini.File, sectionName, key string) (csv *string) {
	sections, err := file.SectionsByName(sectionName)
	if err != nil { // section does not exist
		return nil
	}
	for _, section := range slices.Backward(sections) {
		if !section.HasKey(key) {
			continue
		}
		values := section.Key(key).ValueWithShadows()
		if len(values) > 1 {
			return new(strings.Join(values, ","))
		}
		return nil
	}
	return nil
}
