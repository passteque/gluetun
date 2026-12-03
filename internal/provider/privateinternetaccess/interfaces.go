package privateinternetaccess

import (
	"context"
	"net/http"
)

type RestrictedNetClient interface {
	OpenHTTPSByHostname(ctx context.Context, url string) (httpClient *http.Client, cleanup func() error, err error)
}
