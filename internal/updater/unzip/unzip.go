package unzip

import (
	"context"
	"net/http"
)

type Unzipper struct {
	client *http.Client
}

type contextKey int

const (
	userAgentContextKey contextKey = iota
	browserNavigationContextKey
)

func WithUserAgent(ctx context.Context, userAgent string) context.Context {
	return context.WithValue(ctx, userAgentContextKey, userAgent)
}

// WithBrowserNavigation makes the HTTP request look like a browser navigation
// by adding the `Sec-Fetch-Mode: navigate` header. Cloudflare protected
// endpoints reply with a `403 Forbidden` managed challenge otherwise, even
// when a `User-Agent` header is set.
func WithBrowserNavigation(ctx context.Context) context.Context {
	return context.WithValue(ctx, browserNavigationContextKey, struct{}{})
}

func New(client *http.Client) *Unzipper {
	return &Unzipper{
		client: client,
	}
}
