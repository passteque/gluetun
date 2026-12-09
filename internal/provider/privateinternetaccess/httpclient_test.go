package privateinternetaccess

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_newHTTPClient(t *testing.T) {
	t.Parallel()

	aiaClient := &http.Client{Timeout: time.Second}
	piaClient, err := newHTTPClient("Server-12704-0a", "ca-ontario-so.pvt.site", aiaClient)
	require.NoError(t, err)

	piaTransport, ok := piaClient.Transport.(*transport)
	require.True(t, ok)

	subjects := piaTransport.rootCAs.Subjects() //nolint:staticcheck
	assert.NotEmpty(t, subjects)
	piaCertificateFound := false
	for _, subject := range subjects {
		var rdnSequence pkix.RDNSequence
		_, err := asn1.Unmarshal(subject, &rdnSequence)
		require.NoError(t, err)
		var subjectName pkix.Name
		subjectName.FillFromRDNSequence(&rdnSequence)
		if subjectName.CommonName == "Private Internet Access" {
			piaCertificateFound = true
			break
		}
	}
	assert.True(t, piaCertificateFound)

	assert.Equal(t, "Server-12704-0a", piaTransport.serverName)
	assert.Equal(t, "ca-ontario-so.pvt.site", piaTransport.hostname)
	assert.Same(t, aiaClient, piaTransport.aiaClient)

	activeTransport := piaTransport.getActive()
	assert.Equal(t, uint16(tls.VersionTLS12), activeTransport.TLSClientConfig.MinVersion)
	assert.Equal(t, "Server-12704-0a", activeTransport.TLSClientConfig.ServerName)
	assert.False(t, activeTransport.TLSClientConfig.InsecureSkipVerify)
	assert.Nil(t, activeTransport.TLSClientConfig.VerifyConnection)
}

func Test_transport_RoundTrip(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		serverName      string
		hostname        string
		setup           func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc)
		requestCount    uint
		expectedAIAHits uint32
		expectedErrPart string
		extraErrPart    string
	}{
		"matches_server_name": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 10, []string{"Server-12704-0a"},
					rootCertificate, rootKey, noIntermediateCertificate, noIssuerURLs, validFrom, validUntil)
				return trustedPool, serverCertificate, noAIAHandler
			},
		},
		"matches_wildcard_regional_hostname_via_intermediate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 11, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, intermediateCertificate,
					noIssuerURLs, validFrom, validUntil)
				return trustedPool, serverCertificate, noAIAHandler
			},
		},
		"no_hostname_matches_server_name": {
			serverName: "Server-12704-0a",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					nil, nil, nil, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 40, []string{"Server-12704-0a"},
					rootCertificate, rootKey, nil, nil, validFrom, validUntil)
				return trustedPool, serverCertificate, nil
			},
		},
		"no_hostname_has_no_fallback": {
			serverName: "Server-12704-0a",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					nil, nil, nil, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 41, []string{"*.pvt.site"},
					rootCertificate, rootKey, nil, nil, validFrom, validUntil)
				return trustedPool, serverCertificate, nil
			},
			expectedErrPart: "certificate is valid for *.pvt.site, not Server-12704-0a",
		},
		"rejects_unrelated_domain": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 14, []string{"*.example.com"},
					rootCertificate, rootKey, noIntermediateCertificate, noIssuerURLs, validFrom, validUntil)
				return trustedPool, serverCertificate, noAIAHandler
			},
			expectedErrPart: "not Server-12704-0a",
			extraErrPart:    "not ca-ontario-so.pvt.site",
		},
		"rejects_expired_hostname_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				const expiredOffset = 2 * time.Hour
				expiredFrom := now.Add(-expiredOffset)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 15, []string{"*.pvt.site"},
					rootCertificate, rootKey, noIntermediateCertificate, noIssuerURLs, expiredFrom, validFrom)
				return trustedPool, serverCertificate, noAIAHandler
			},
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_hostname_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				trustedRootCertificate, _ := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				untrustedRootCertificate, untrustedRootKey := makeTestCA(t, 3, "Untrusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(trustedRootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 16, []string{"*.pvt.site"},
					untrustedRootCertificate, untrustedRootKey, noIntermediateCertificate,
					noIssuerURLs, validFrom, validUntil)
				return trustedPool, serverCertificate, noAIAHandler
			},
			expectedErrPart: "certificate signed by unknown authority",
		},
		"rejects_expired_server_name_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				const expiredOffset = 2 * time.Hour
				expiredFrom := now.Add(-expiredOffset)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 17, []string{"Server-12704-0a"},
					rootCertificate, rootKey, noIntermediateCertificate, noIssuerURLs, expiredFrom, validFrom)
				return trustedPool, serverCertificate, noAIAHandler
			},
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_server_name_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				trustedRootCertificate, _ := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				untrustedRootCertificate, untrustedRootKey := makeTestCA(t, 3, "Untrusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(trustedRootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 18, []string{"Server-12704-0a"},
					untrustedRootCertificate, untrustedRootKey, noIntermediateCertificate,
					noIssuerURLs, validFrom, validUntil)
				return trustedPool, serverCertificate, noAIAHandler
			},
			expectedErrPart: "certificate signed by unknown authority",
		},
		"leaf_only_fetches_der_aia_intermediate_and_reuses_transport": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 19, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/intermediate.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					writer.Header().Set("Content-Type", "application/pkix-cert")
					_, _ = writer.Write(intermediateCertificate.Raw)
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			requestCount:    2,
			expectedAIAHits: 1,
		},
		"leaf_only_fetches_pem_aia_intermediate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 20, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/intermediate.pem"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					pemBytes := pem.EncodeToMemory(&pem.Block{
						Type:  "CERTIFICATE",
						Bytes: intermediateCertificate.Raw,
					})
					_, _ = writer.Write(pemBytes)
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 1,
		},
		"leaf_only_fetches_multi_level_aia_intermediates": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				subIntermediateCertificate, subIntermediateKey := makeTestCA(t, 21, "Trusted Sub Intermediate",
					intermediateCertificate, intermediateKey, []string{aiaBaseURL + "/level1.der"},
					validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 22, []string{"*.pvt.site"},
					subIntermediateCertificate, subIntermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/level2.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, request *http.Request) {
					switch request.URL.Path {
					case "/level1.der":
						_, _ = writer.Write(intermediateCertificate.Raw)
					case "/level2.der":
						_, _ = writer.Write(subIntermediateCertificate.Raw)
					default:
						writer.WriteHeader(http.StatusNotFound)
					}
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 2,
		},
		"leaf_only_rejects_untrusted_root_via_aia": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				trustedRootCertificate, _ := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				untrustedRootCertificate, untrustedRootKey := makeTestCA(t, 3, "Untrusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				untrustedIntermediateCertificate, untrustedIntermediateKey := makeTestCA(t, 23,
					"Untrusted Intermediate", untrustedRootCertificate, untrustedRootKey,
					[]string{aiaBaseURL + "/untrusted-root.der"}, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(trustedRootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 24, []string{"*.pvt.site"},
					untrustedIntermediateCertificate, untrustedIntermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/untrusted-inter.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, request *http.Request) {
					switch request.URL.Path {
					case "/untrusted-inter.der":
						_, _ = writer.Write(untrustedIntermediateCertificate.Raw)
					case "/untrusted-root.der":
						_, _ = writer.Write(untrustedRootCertificate.Raw)
					default:
						writer.WriteHeader(http.StatusNotFound)
					}
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 2,
			expectedErrPart: "certificate signed by unknown authority",
		},
		"leaf_only_unrelated_domain_skips_aia_fetch": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 25, []string{"*.example.com"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/intermediate.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					_, _ = writer.Write(intermediateCertificate.Raw)
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 0,
			expectedErrPart: "not Server-12704-0a",
			extraErrPart:    "not ca-ontario-so.pvt.site",
		},
		"leaf_only_expired_certificate_skips_aia_fetch": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				const expiredOffset = 2 * time.Hour
				expiredFrom := now.Add(-expiredOffset)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 26, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/intermediate.der"}, expiredFrom, validFrom)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					_, _ = writer.Write(intermediateCertificate.Raw)
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate has expired",
		},
		"leaf_only_rejects_non_http_aia_scheme": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, _ string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)
				noAIAHandler := http.HandlerFunc(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 27, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{"file:///etc/passwd"}, validFrom, validUntil)
				return trustedPool, serverCertificate, noAIAHandler
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "unsupported AIA URL scheme",
		},
		"leaf_only_rejects_failing_aia_endpoint": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 28, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/intermediate.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					writer.WriteHeader(http.StatusInternalServerError)
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "unexpected HTTP status 500",
		},
		"leaf_only_rejects_oversized_aia_response": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 29, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/oversized.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					const oversizedBytes = 65 * 1024
					_, _ = writer.Write(bytes.Repeat([]byte("A"), oversizedBytes))
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "exceeds 65536 bytes",
		},
		"leaf_only_rejects_non_ca_aia_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			setup: func(t *testing.T, aiaBaseURL string) (*x509.CertPool, tls.Certificate, http.HandlerFunc) {
				t.Helper()
				now := time.Now()
				validFrom := now.Add(-time.Hour)
				validUntil := now.Add(time.Hour)
				noParentCertificate := (*x509.Certificate)(nil)
				noParentKey := (*ecdsa.PrivateKey)(nil)
				noIntermediateCertificate := (*x509.Certificate)(nil)
				noIssuerURLs := []string(nil)

				rootCertificate, rootKey := makeTestCA(t, 1, "Trusted Test Root",
					noParentCertificate, noParentKey, noIssuerURLs, validFrom, validUntil)
				intermediateCertificate, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
					rootCertificate, rootKey, noIssuerURLs, validFrom, validUntil)
				nonCALeafCertificate := makeTestLeafCertificate(t, 99, []string{"leaf.example.com"},
					rootCertificate, rootKey, noIntermediateCertificate, noIssuerURLs, validFrom, validUntil)
				trustedPool := x509.NewCertPool()
				trustedPool.AddCert(rootCertificate)
				serverCertificate := makeTestLeafCertificate(t, 30, []string{"*.pvt.site"},
					intermediateCertificate, intermediateKey, noIntermediateCertificate,
					[]string{aiaBaseURL + "/leaf.der"}, validFrom, validUntil)
				aiaHandler := func(writer http.ResponseWriter, _ *http.Request) {
					_, _ = writer.Write(nonCALeafCertificate.Certificate[0])
				}
				return trustedPool, serverCertificate, aiaHandler
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "no CA certificate found",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var aiaHits atomic.Uint32
			var aiaHandler http.HandlerFunc
			aiaServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				aiaHits.Add(1)
				if aiaHandler != nil {
					aiaHandler(writer, request)
					return
				}
				writer.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(aiaServer.Close)

			trustedPool, serverCertificate, handler := testCase.setup(t, aiaServer.URL)
			aiaHandler = handler

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusOK)
			}))
			server.TLS = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{serverCertificate},
			}
			server.StartTLS()
			t.Cleanup(server.Close)

			client := &http.Client{
				Transport: newTransport(trustedPool, testCase.serverName,
					testCase.hostname, aiaServer.Client()),
			}
			t.Cleanup(client.CloseIdleConnections)

			requestsToRun := max(testCase.requestCount, 1)
			for range requestsToRun {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
				require.NoError(t, err)

				response, err := client.Do(request)
				if testCase.expectedErrPart != "" {
					require.Error(t, err)
					assert.ErrorContains(t, err, testCase.expectedErrPart)
					if testCase.extraErrPart != "" {
						assert.ErrorContains(t, err, testCase.extraErrPart)
					}
					break
				}

				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, response.StatusCode)
				_ = response.Body.Close()
				client.CloseIdleConnections()
			}

			assert.Equal(t, testCase.expectedAIAHits, aiaHits.Load())
		})
	}
}

func makeTestCA(t *testing.T, serial int64, commonName string,
	parentCertificate *x509.Certificate, parentKey *ecdsa.PrivateKey,
	issuingCertificateURLs []string, notBefore, notAfter time.Time,
) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		IssuingCertificateURL: issuingCertificateURLs,
	}

	signerCertificate := template
	signerKey := key
	if parentCertificate != nil {
		signerCertificate = parentCertificate
		signerKey = parentKey
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, signerCertificate, &key.PublicKey, signerKey)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(derBytes)
	require.NoError(t, err)

	return certificate, key
}

func makeTestLeafCertificate(t *testing.T, serial int64, dnsNames []string,
	signerCertificate *x509.Certificate, signerKey *ecdsa.PrivateKey,
	intermediateCertificate *x509.Certificate, issuingCertificateURLs []string,
	notBefore, notAfter time.Time,
) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: issuingCertificateURLs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, signerCertificate, &key.PublicKey, signerKey)
	require.NoError(t, err)

	chain := [][]byte{derBytes}
	if intermediateCertificate != nil {
		chain = append(chain, intermediateCertificate.Raw)
	}

	return tls.Certificate{
		Certificate: chain,
		PrivateKey:  key,
	}
}
