package custom

import (
	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/models"
)

type Extractor interface {
	Data(filepath string) (lines []string,
		connection models.Connection, err error)
}

// Storage is the servers data, used to find PIA server hostnames.
type Storage interface {
	GetFilterChoices(provider string) models.FilterChoices
	FilterServers(provider string, selection settings.ServerSelection) (servers []models.Server, err error)
}
