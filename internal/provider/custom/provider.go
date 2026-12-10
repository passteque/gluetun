package custom

import (
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

type Provider struct {
	storage   Storage
	extractor Extractor
	common.Fetcher
}

func New(storage Storage, extractor Extractor) *Provider {
	return &Provider{
		storage:   storage,
		extractor: extractor,
		Fetcher:   utils.NewNoFetcher(providers.Custom),
	}
}

func (p *Provider) Name() string {
	return providers.Custom
}
