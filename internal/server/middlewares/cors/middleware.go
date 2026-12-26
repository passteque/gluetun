package cors

import (
	"net/http"
	"slices"
)

// New returns a middleware allowing web pages served from one of the
// allowed origins to use the control server. An allowed origin can be "*"
// to allow every origin. If there is no allowed origin, the middleware
// leaves requests and responses unchanged.
//
// It must wrap the authentication middleware, since browsers never send
// credentials in preflight requests.
func New(allowedOrigins []string) (
	middleware func(http.Handler) http.Handler,
) {
	return func(handler http.Handler) http.Handler {
		if len(allowedOrigins) == 0 {
			return handler
		}
		return &corsMiddleware{
			childHandler:   handler,
			allowedOrigins: allowedOrigins,
			allowAll:       slices.Contains(allowedOrigins, "*"),
		}
	}
}

type corsMiddleware struct {
	childHandler   http.Handler
	allowedOrigins []string
	allowAll       bool
}

func (m *corsMiddleware) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	headers := writer.Header()
	origin := request.Header.Get("Origin")
	var allowed bool
	if m.allowAll {
		allowed = origin != ""
		headers.Set("Access-Control-Allow-Origin", "*")
	} else {
		// The response depends on the origin, so caches must not share it between origins.
		headers.Add("Vary", "Origin")
		allowed = slices.Contains(m.allowedOrigins, origin)
		if allowed {
			headers.Set("Access-Control-Allow-Origin", origin)
		}
	}

	isPreflight := request.Method == http.MethodOptions &&
		request.Header.Get("Access-Control-Request-Method") != ""
	if !allowed || !isPreflight {
		m.childHandler.ServeHTTP(writer, request)
		return
	}

	headers.Set("Access-Control-Allow-Methods", "GET, PUT")
	headers.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
	writer.WriteHeader(http.StatusNoContent)
}
