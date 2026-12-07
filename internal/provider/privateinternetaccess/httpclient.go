package privateinternetaccess

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/provider/utils"
)

// newHTTPClient builds an HTTP client for the PIA in-tunnel port forwarding API.
// See [newPIATransport] on what the aiaClient argument is.
func newHTTPClient(serverName, hostname string, aiaClient *http.Client) (client *http.Client, err error) {
	rootCAs, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("loading system certificates: %w", err)
	}

	const piaCertificate = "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" //nolint:lll
	pemPIACertificate := strings.Join(utils.WrapOpenvpnCA(piaCertificate), "\n")
	ok := rootCAs.AppendCertsFromPEM([]byte(pemPIACertificate))
	if !ok {
		panic("cannot load custom PIA certificate")
	}

	const clientTimeout = 30 * time.Second
	return &http.Client{
		Transport: newPIATransport(rootCAs, serverName, hostname, aiaClient),
		Timeout:   clientTimeout,
	}, nil
}

type piaTransport struct {
	rootCAs    *x509.CertPool
	serverName string
	hostname   string
	aiaClient  *http.Client

	mutex            sync.Mutex
	active           *http.Transport
	activeServerName string
}

// newPIATransport builds an http.RoundTripper that uses Go's default TLS
// verification (without InsecureSkipVerify or a custom VerifyConnection). It
// first tries serverName (e.g. Server-12704-0a, signed by the PIA CA) and
// falls back on x509.HostnameError to hostname (e.g. *.pvt.site, signed by a
// public CA in rootCAs). If a gateway omits an intermediate CA certificate
// (x509.UnknownAuthorityError), aiaClient is used to fetch the missing
// intermediate(s) from the certificate's AIA CA Issuers URLs, verify the full
// chain against rootCAs, and retry with a standard transport whose cloned root
// pool includes only the verified intermediate(s).
func newPIATransport(rootCAs *x509.CertPool, serverName, hostname string, aiaClient *http.Client) *piaTransport {
	return &piaTransport{
		rootCAs:          rootCAs,
		serverName:       serverName,
		hostname:         hostname,
		aiaClient:        aiaClient,
		active:           newBaseTransport(rootCAs, serverName),
		activeServerName: serverName,
	}
}

func newBaseTransport(rootCAs *x509.CertPool, serverName string) *http.Transport {
	//nolint:mnd
	return &http.Transport{
		// Settings taken from http.DefaultTransport
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			RootCAs:    rootCAs,
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
		},
	}
}

func (t *piaTransport) CloseIdleConnections() {
	transport, _ := t.getActive()
	transport.CloseIdleConnections()
}

func (t *piaTransport) getActive() (transport *http.Transport, serverName string) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	return t.active, t.activeServerName
}

func (t *piaTransport) setActive(newTransport *http.Transport, serverName string) {
	t.mutex.Lock()
	previous := t.active
	t.active = newTransport
	t.activeServerName = serverName
	t.mutex.Unlock()
	previous.CloseIdleConnections()
}

func (t *piaTransport) alternateServerName(current string) string {
	if current == t.serverName {
		return t.hostname
	}
	return t.serverName
}

func (t *piaTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport, currentServerName := t.getActive()
	response, err := transport.RoundTrip(request)
	if err == nil {
		return response, nil
	}

	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		alternateName := t.alternateServerName(currentServerName)
		altTransport := newBaseTransport(t.rootCAs, alternateName)
		altResponse, altErr := altTransport.RoundTrip(request)
		if altErr == nil {
			t.setActive(altTransport, alternateName)
			return altResponse, nil
		}
		altTransport.CloseIdleConnections()
		if errors.As(altErr, &hostnameErr) {
			return nil, errors.Join(err, altErr)
		}
		err = altErr
	}

	var certVerifyErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	if !errors.As(err, &certVerifyErr) || !errors.As(certVerifyErr.Err, &unknownAuthority) {
		return nil, err
	}

	aiaTransport, matchedName, aiaErr := t.buildAIATransport(
		request.Context(), certVerifyErr.UnverifiedCertificates)
	if aiaErr != nil {
		return nil, fmt.Errorf("%w (fetching AIA intermediate: %w)", err, aiaErr)
	}
	if aiaTransport == nil {
		return nil, err
	}

	aiaResponse, aiaRetryErr := aiaTransport.RoundTrip(request)
	if aiaRetryErr != nil {
		aiaTransport.CloseIdleConnections()
		return nil, aiaRetryErr
	}
	t.setActive(aiaTransport, matchedName)
	return aiaResponse, nil
}

func (t *piaTransport) buildAIATransport(ctx context.Context, peerCertificates []*x509.Certificate) (
	transport *http.Transport, matchedName string, err error,
) {
	if len(peerCertificates) == 0 {
		return nil, "", nil
	}

	leaf := peerCertificates[0]
	matchedName = matchExpectedName(leaf, t.serverName, t.hostname)
	if matchedName == "" {
		return nil, "", nil
	}

	const aiaTimeout = 3 * time.Second
	aiaCtx, cancel := context.WithTimeout(ctx, aiaTimeout)
	defer cancel()

	intermediates := x509.NewCertPool()
	for _, certificate := range peerCertificates[1:] {
		intermediates.AddCert(certificate)
	}

	frontier := peerCertificates
	visitedURLs := make(map[string]struct{})
	const maxAIADepth = 3
	const maxAIAFetches = 4
	fetchesUsed := 0
	var fetchErrs []error

	for range maxAIADepth {
		issuerURLs := collectIssuerURLs(frontier, visitedURLs)
		if len(issuerURLs) == 0 {
			break
		}

		var nextFrontier []*x509.Certificate
		for _, issuerURL := range issuerURLs {
			if fetchesUsed >= maxAIAFetches {
				break
			}
			fetchesUsed++

			fetchedCerts, fetchErr := fetchAIACertificates(aiaCtx, t.aiaClient, issuerURL)
			if fetchErr != nil {
				fetchErrs = append(fetchErrs, fetchErr)
				continue
			}

			for _, fetchedCert := range fetchedCerts {
				intermediates.AddCert(fetchedCert)
				nextFrontier = append(nextFrontier, fetchedCert)
			}

			chains, verifyErr := leaf.Verify(x509.VerifyOptions{
				DNSName:       matchedName,
				Intermediates: intermediates,
				Roots:         t.rootCAs,
			})
			if verifyErr == nil && len(chains) > 0 {
				augmentedRoots := t.rootCAs.Clone()
				for _, intermediate := range chains[0][1 : len(chains[0])-1] {
					augmentedRoots.AddCert(intermediate)
				}
				return newBaseTransport(augmentedRoots, matchedName), matchedName, nil
			}
			var unknownAuthority x509.UnknownAuthorityError
			if verifyErr != nil && !errors.As(verifyErr, &unknownAuthority) {
				return nil, "", verifyErr
			}
		}

		frontier = nextFrontier
	}

	if len(fetchErrs) > 0 {
		return nil, "", errors.Join(fetchErrs...)
	}
	return nil, "", nil
}

func fetchAIACertificates(ctx context.Context, client *http.Client, rawURL string) (
	certificates []*x509.Certificate, err error,
) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parsing AIA URL: %w", err)
	}
	if (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, fmt.Errorf("unsupported AIA URL scheme %q", parsedURL.Scheme)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("creating AIA request: %w", err)
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("requesting AIA certificate: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}

	const maxCertificateBytes = 64 * 1024
	body, err := io.ReadAll(io.LimitReader(response.Body, maxCertificateBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading AIA response: %w", err)
	}
	if len(body) > maxCertificateBytes {
		return nil, fmt.Errorf("AIA certificate response exceeds %d bytes", maxCertificateBytes)
	}

	certificates, err = parseAIACertificates(body)
	if err != nil {
		return nil, fmt.Errorf("parsing AIA certificate: %w", err)
	}

	return certificates, nil
}

func collectIssuerURLs(certificates []*x509.Certificate, visitedURLs map[string]struct{}) []string {
	var issuerURLs []string
	for _, certificate := range certificates {
		if isSelfSigned(certificate) {
			continue
		}
		for _, issuerURL := range certificate.IssuingCertificateURL {
			if _, visited := visitedURLs[issuerURL]; visited {
				continue
			}
			visitedURLs[issuerURL] = struct{}{}
			issuerURLs = append(issuerURLs, issuerURL)
		}
	}
	return issuerURLs
}

func matchExpectedName(certificate *x509.Certificate, serverName, hostname string) string {
	if certificate.VerifyHostname(serverName) == nil {
		return serverName
	}
	if certificate.VerifyHostname(hostname) == nil {
		return hostname
	}
	return ""
}

func isSelfSigned(certificate *x509.Certificate) bool {
	return bytes.Equal(certificate.RawIssuer, certificate.RawSubject)
}

func parseAIACertificates(data []byte) (certificates []*x509.Certificate, err error) {
	parsed, derErr := x509.ParseCertificates(data)
	if derErr == nil && len(parsed) > 0 {
		return filterCACertificates(parsed)
	}

	remaining := data
	for len(remaining) > 0 {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parsing PEM certificate: %w", parseErr)
		}
		parsed = append(parsed, certificate)
	}
	if len(parsed) == 0 {
		if derErr != nil {
			return nil, derErr
		}
		return nil, errors.New("no certificates found in response")
	}

	return filterCACertificates(parsed)
}

func filterCACertificates(certificates []*x509.Certificate) ([]*x509.Certificate, error) {
	caCertificates := make([]*x509.Certificate, 0, len(certificates))
	for _, certificate := range certificates {
		if certificate.IsCA {
			caCertificates = append(caCertificates, certificate)
		}
	}
	if len(caCertificates) == 0 {
		return nil, errors.New("no CA certificate found in response")
	}
	return caCertificates, nil
}
