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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/provider/utils"
)

// newHTTPClient builds an [http.Client] for the PIA in-tunnel port forwarding API.
// See [newTransport] on what the aiaClient argument is.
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

	const timeout = 30 * time.Second
	return &http.Client{
		Transport: newTransport(rootCAs, serverName, hostname, aiaClient),
		Timeout:   timeout,
	}, nil
}

type transport struct {
	rootCAs    *x509.CertPool
	serverName string
	hostname   string
	aiaClient  *http.Client

	mutex  sync.Mutex
	active *http.Transport
}

// newTransport builds an [http.RoundTripper] that uses Go's default TLS
// verification (without [tls.Config.InsecureSkipVerify] or a custom
// [tls.Config.VerifyConnection]). It first tries serverName (e.g.
// Server-12704-0a, signed by the PIA CA) and falls back on
// [x509.HostnameError] to hostname (e.g. *.pvt.site, signed by a public CA
// in rootCAs). The hostname is empty with the custom provider, in which case
// there is no fallback. If a gateway omits an intermediate CA certificate
// ([x509.UnknownAuthorityError]), aiaClient is used to fetch the missing
// intermediate(s) from the certificate's AIA CA Issuers URLs, verify the full
// chain against rootCAs, and retry with a standard [http.Transport] whose
// cloned root pool includes only the verified intermediate(s).
func newTransport(rootCAs *x509.CertPool, serverName, hostname string, aiaClient *http.Client) *transport {
	return &transport{
		rootCAs:    rootCAs,
		serverName: serverName,
		hostname:   hostname,
		aiaClient:  aiaClient,
		active:     newBaseTransport(rootCAs, serverName),
	}
}

func newBaseTransport(rootCAs *x509.CertPool, serverName string) *http.Transport {
	//nolint:mnd
	return &http.Transport{
		// Settings taken from [http.DefaultTransport]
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

func (t *transport) CloseIdleConnections() {
	t.getActive().CloseIdleConnections()
}

func (t *transport) getActive() *http.Transport {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	return t.active
}

func (t *transport) setActive(transport *http.Transport) {
	t.mutex.Lock()
	previous := t.active
	t.active = transport
	t.mutex.Unlock()
	previous.CloseIdleConnections()
}

func (t *transport) RoundTrip(request *http.Request) (*http.Response, error) {
	activeTransport := t.getActive()
	response, err := activeTransport.RoundTrip(request)
	if err == nil {
		return response, nil
	}

	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) && t.hostname != "" &&
		activeTransport.TLSClientConfig.ServerName != t.hostname {
		hostnameTransport := newBaseTransport(t.rootCAs, t.hostname)
		var retryErr error
		response, retryErr = hostnameTransport.RoundTrip(request)
		if retryErr == nil {
			t.setActive(hostnameTransport)
			return response, nil
		}
		hostnameTransport.CloseIdleConnections()
		err = errors.Join(err, retryErr)
		if errors.As(retryErr, &hostnameErr) {
			return nil, err
		}
	}

	var certificateVerifyErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	if !errors.As(err, &certificateVerifyErr) || !errors.As(err, &unknownAuthority) {
		return nil, err
	}

	aiaTransport, ok, aiaErr := t.buildAIATransport(
		request.Context(), certificateVerifyErr.UnverifiedCertificates)
	if aiaErr != nil {
		return nil, fmt.Errorf("%w (fetching AIA intermediate: %w)", err, aiaErr)
	} else if !ok {
		// No usable AIA intermediate chain was found for the peer certificate.
		return nil, err
	}

	response, retryErr := aiaTransport.RoundTrip(request)
	if retryErr != nil {
		aiaTransport.CloseIdleConnections()
		return nil, errors.Join(err, retryErr)
	}
	t.setActive(aiaTransport)
	return response, nil
}

func (t *transport) buildAIATransport(ctx context.Context, peerCertificates []*x509.Certificate) (
	httpTransport *http.Transport, ok bool, err error,
) {
	if len(peerCertificates) == 0 {
		return nil, false, nil
	}

	leaf := peerCertificates[0]
	matchedName := matchExpectedName(leaf, t.serverName, t.hostname)
	if matchedName == "" {
		return nil, false, nil
	}

	intermediates := x509.NewCertPool()
	for _, certificate := range peerCertificates[1:] {
		intermediates.AddCert(certificate)
	}

	frontier := peerCertificates
	visitedURLs := make(map[string]struct{})
	const maxAIADepth = 3
	var fetchErrs []error

	for range maxAIADepth {
		issuerURLs := collectIssuerURLs(frontier, visitedURLs)
		if len(issuerURLs) == 0 {
			break
		}

		var nextFrontier []*x509.Certificate
		for _, issuerURL := range issuerURLs {
			fetchedCertificates, fetchErr := fetchAIACertificates(ctx, t.aiaClient, issuerURL)
			if fetchErr != nil {
				fetchErrs = append(fetchErrs, fetchErr)
				continue
			}

			for _, fetchedCertificate := range fetchedCertificates {
				intermediates.AddCert(fetchedCertificate)
				nextFrontier = append(nextFrontier, fetchedCertificate)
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
				return newBaseTransport(augmentedRoots, matchedName), true, nil
			}
			var unknownAuthority x509.UnknownAuthorityError
			if verifyErr != nil && !errors.As(verifyErr, &unknownAuthority) {
				return nil, false, fmt.Errorf("verifying certificate chain: %w", verifyErr)
			}
		}

		frontier = nextFrontier
	}

	if len(fetchErrs) > 0 {
		return nil, false, errors.Join(fetchErrs...)
	}
	return nil, false, nil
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
	} else if len(body) > maxCertificateBytes {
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
		if bytes.Equal(certificate.RawIssuer, certificate.RawSubject) { // self signed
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

func parseAIACertificates(data []byte) (certificates []*x509.Certificate, err error) {
	parsed, derErr := x509.ParseCertificates(data)
	if derErr != nil || len(parsed) == 0 {
		parsed, err = parsePEMCertificates(data)
		if err != nil {
			return nil, err
		} else if len(parsed) == 0 {
			if derErr != nil {
				return nil, fmt.Errorf("parsing DER certificate: %w", derErr)
			}
			return nil, errors.New("no certificates found in response")
		}
	}

	caCertificates := slices.DeleteFunc(parsed, func(certificate *x509.Certificate) bool {
		return !certificate.IsCA
	})
	if len(caCertificates) == 0 {
		return nil, errors.New("no CA certificate found in response")
	}
	return caCertificates, nil
}

func parsePEMCertificates(data []byte) (certificates []*x509.Certificate, err error) {
	remaining := data
	for len(remaining) > 0 {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			break
		} else if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing PEM certificate: %w", err)
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}
