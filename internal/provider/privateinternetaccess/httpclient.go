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

	//nolint:mnd
	return &http.Client{
		Transport: &http.Transport{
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
			TLSClientConfig:       makeTLSConfig(rootCAs, serverName, hostname, aiaClient),
		},
		Timeout: 30 * time.Second,
	}, nil
}

// makeTLSConfig builds a TLS configuration that validates the server certificate
// against serverName (e.g. Server-12704-0a, signed by the PIA CA) and, when
// hostname is set and differs, also accepts certificates valid for the regional
// hostname (e.g. *.pvt.site, signed by a public CA in rootCAs). When aiaClient
// is provided and a peer presents an incomplete certificate chain, missing
// intermediate CA certificates are fetched from the certificate's AIA CA Issuers
// URLs and added only to the intermediates pool (never rootCAs).
func makeTLSConfig(rootCAs *x509.CertPool, serverName, hostname string, aiaClient *http.Client) *tls.Config {
	tlsConfig := &tls.Config{
		RootCAs:    rootCAs,
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}
	if (hostname == "" || hostname == serverName) && aiaClient == nil {
		return tlsConfig
	}

	var fetcher *aiaCertificateFetcher
	if aiaClient != nil {
		fetcher = newAIACertificateFetcher(aiaClient)
	}

	tlsConfig.InsecureSkipVerify = true
	tlsConfig.VerifyConnection = func(connectionState tls.ConnectionState) error {
		if len(connectionState.PeerCertificates) == 0 {
			return errors.New("no peer certificates presented")
		}

		leaf := connectionState.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, certificate := range connectionState.PeerCertificates[1:] {
			intermediates.AddCert(certificate)
		}

		err := verifyCertificateForNames(leaf, intermediates, rootCAs, serverName, hostname)
		if err == nil || fetcher == nil {
			return err
		}

		var unknownAuthority x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuthority) {
			return err
		}

		return fetcher.verifyWithAIA(connectionState.PeerCertificates, intermediates, rootCAs, serverName, hostname, err)
	}
	return tlsConfig
}

func verifyCertificateForNames(leaf *x509.Certificate, intermediates, rootCAs *x509.CertPool,
	serverName, hostname string,
) error {
	verifyOptions := x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: intermediates,
		Roots:         rootCAs,
	}
	_, serverNameErr := leaf.Verify(verifyOptions)
	if serverNameErr == nil {
		return nil
	}

	if hostname == "" || hostname == serverName {
		return serverNameErr
	}

	var hostnameMismatch x509.HostnameError
	if !errors.As(serverNameErr, &hostnameMismatch) {
		return serverNameErr
	}

	verifyOptions.DNSName = hostname
	_, hostnameErr := leaf.Verify(verifyOptions)
	if hostnameErr == nil {
		return nil
	}
	if !errors.As(hostnameErr, &hostnameMismatch) {
		return hostnameErr
	}

	return errors.Join(serverNameErr, hostnameErr)
}

type aiaCertificateFetcher struct {
	client *http.Client
	mutex  sync.Mutex
	cache  map[string][]*x509.Certificate
}

func newAIACertificateFetcher(client *http.Client) *aiaCertificateFetcher {
	return &aiaCertificateFetcher{
		client: client,
		cache:  make(map[string][]*x509.Certificate),
	}
}

func (f *aiaCertificateFetcher) verifyWithAIA(peerCertificates []*x509.Certificate,
	intermediates, rootCAs *x509.CertPool, serverName, hostname string, initialErr error,
) error {
	leaf := peerCertificates[0]
	if !certificateMatchesExpectedName(leaf, serverName, hostname) {
		return initialErr
	}

	const aiaTimeout = 3 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), aiaTimeout)
	defer cancel()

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
			fetchedCerts, ok := f.cached(issuerURL)
			if !ok {
				if fetchesUsed >= maxAIAFetches {
					break
				}
				fetchesUsed++
				var fetchErr error
				fetchedCerts, fetchErr = f.fetchAndCache(ctx, issuerURL)
				if fetchErr != nil {
					fetchErrs = append(fetchErrs, fetchErr)
					continue
				}
			}

			for _, fetchedCert := range fetchedCerts {
				intermediates.AddCert(fetchedCert)
				nextFrontier = append(nextFrontier, fetchedCert)
			}

			verifyErr := verifyCertificateForNames(leaf, intermediates, rootCAs, serverName, hostname)
			if verifyErr == nil {
				return nil
			}
			var unknownAuthority x509.UnknownAuthorityError
			if !errors.As(verifyErr, &unknownAuthority) {
				return verifyErr
			}
		}

		frontier = nextFrontier
	}

	if len(fetchErrs) > 0 {
		return fmt.Errorf("%w (fetching AIA intermediate: %w)", initialErr, errors.Join(fetchErrs...))
	}
	return initialErr
}

func (f *aiaCertificateFetcher) cached(rawURL string) (certificates []*x509.Certificate, ok bool) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	certificates, ok = f.cache[rawURL]
	return certificates, ok
}

func (f *aiaCertificateFetcher) fetchAndCache(ctx context.Context, rawURL string) (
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

	response, err := f.client.Do(request)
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

	const maxCachedURLs = 16
	f.mutex.Lock()
	if len(f.cache) < maxCachedURLs {
		f.cache[rawURL] = certificates
	}
	f.mutex.Unlock()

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

func certificateMatchesExpectedName(certificate *x509.Certificate, serverName, hostname string) bool {
	if certificate.VerifyHostname(serverName) == nil {
		return true
	}
	if hostname != "" && hostname != serverName && certificate.VerifyHostname(hostname) == nil {
		return true
	}
	return false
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
