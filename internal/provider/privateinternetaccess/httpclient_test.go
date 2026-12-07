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

	transport, ok := piaClient.Transport.(*piaTransport)
	require.True(t, ok)

	subjects := transport.rootCAs.Subjects() //nolint:staticcheck
	assert.NotEmpty(t, subjects)
	piaCertFound := false
	for _, subject := range subjects {
		var rdnSequence pkix.RDNSequence
		_, err := asn1.Unmarshal(subject, &rdnSequence)
		require.NoError(t, err)
		var subjectName pkix.Name
		subjectName.FillFromRDNSequence(&rdnSequence)
		if subjectName.CommonName == "Private Internet Access" {
			piaCertFound = true
			break
		}
	}
	assert.True(t, piaCertFound)

	assert.Equal(t, "Server-12704-0a", transport.serverName)
	assert.Equal(t, "ca-ontario-so.pvt.site", transport.hostname)
	assert.Same(t, aiaClient, transport.aiaClient)

	activeTransport, activeServerName := transport.getActive()
	assert.Equal(t, "Server-12704-0a", activeServerName)
	assert.Equal(t, uint16(tls.VersionTLS12), activeTransport.TLSClientConfig.MinVersion)
	assert.Equal(t, "Server-12704-0a", activeTransport.TLSClientConfig.ServerName)
	assert.False(t, activeTransport.TLSClientConfig.InsecureSkipVerify)
	assert.Nil(t, activeTransport.TLSClientConfig.VerifyConnection)
}

func Test_piaTransport_RoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Now()
	const validWindow = time.Hour
	const expiredOffset = 2 * time.Hour
	validFrom := now.Add(-validWindow)
	validUntil := now.Add(validWindow)
	expiredFrom := now.Add(-expiredOffset)

	trustedRootCert, trustedRootKey := makeTestCA(t, 1, "Trusted Test Root",
		nil, nil, nil, validFrom, validUntil)
	intermediateCert, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
		trustedRootCert, trustedRootKey, nil, validFrom, validUntil)
	untrustedRootCert, untrustedRootKey := makeTestCA(t, 3, "Untrusted Test Root",
		nil, nil, nil, validFrom, validUntil)

	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(trustedRootCert)

	nonCALeafCert := makeTestLeafCert(t, 99, []string{"leaf.example.com"},
		trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)

	testCases := map[string]struct {
		serverName       string
		hostname         string
		aiaHandler       func(writer http.ResponseWriter, request *http.Request)
		buildServerCerts func(t *testing.T, aiaBaseURL string, aiaCertsByPath map[string][]byte) []tls.Certificate
		requestCount     int
		expectedAIAHits  int32
		expectedErrPart  string
		extraErrPart     string
	}{
		"matches_server_name": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 10, []string{"Server-12704-0a"},
					trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)}
			},
		},
		"matches_wildcard_regional_hostname_via_intermediate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 11, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, intermediateCert, nil, validFrom, validUntil)}
			},
		},
		"rotates_from_hostname_back_to_server_name": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				hostnameCert := makeTestLeafCert(t, 12, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, intermediateCert, nil, validFrom, validUntil)
				serverNameCert := makeTestLeafCert(t, 13, []string{"Server-12704-0a"},
					trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)
				return []tls.Certificate{hostnameCert, serverNameCert}
			},
			requestCount: 2,
		},
		"rejects_unrelated_domain": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 14, []string{"*.example.com"},
					trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)}
			},
			expectedErrPart: "not Server-12704-0a",
			extraErrPart:    "not ca-ontario-so.pvt.site",
		},
		"rejects_expired_hostname_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 15, []string{"*.pvt.site"},
					trustedRootCert, trustedRootKey, nil, nil, expiredFrom, validFrom)}
			},
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_hostname_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 16, []string{"*.pvt.site"},
					untrustedRootCert, untrustedRootKey, nil, nil, validFrom, validUntil)}
			},
			expectedErrPart: "certificate signed by unknown authority",
		},
		"rejects_expired_server_name_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 17, []string{"Server-12704-0a"},
					trustedRootCert, trustedRootKey, nil, nil, expiredFrom, validFrom)}
			},
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_server_name_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 18, []string{"Server-12704-0a"},
					untrustedRootCert, untrustedRootKey, nil, nil, validFrom, validUntil)}
			},
			expectedErrPart: "certificate signed by unknown authority",
		},
		"leaf_only_fetches_der_aia_intermediate_and_reuses_transport": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", "application/pkix-cert")
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 19, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)}
			},
			requestCount:    2,
			expectedAIAHits: 1,
		},
		"leaf_only_fetches_pem_aia_intermediate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				pemBytes := pem.EncodeToMemory(&pem.Block{
					Type:  "CERTIFICATE",
					Bytes: intermediateCert.Raw,
				})
				_, _ = writer.Write(pemBytes)
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 20, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.pem"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 1,
		},
		"leaf_only_fetches_multi_level_aia_intermediates": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, aiaBaseURL string, aiaCertsByPath map[string][]byte) []tls.Certificate {
				t.Helper()
				subIntermediateCert, subIntermediateKey := makeTestCA(t, 21, "Trusted Sub Intermediate",
					intermediateCert, intermediateKey, []string{aiaBaseURL + "/level1.der"},
					validFrom, validUntil)
				aiaCertsByPath["/level1.der"] = intermediateCert.Raw
				aiaCertsByPath["/level2.der"] = subIntermediateCert.Raw
				return []tls.Certificate{makeTestLeafCert(t, 22, []string{"*.pvt.site"},
					subIntermediateCert, subIntermediateKey, nil, []string{aiaBaseURL + "/level2.der"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 2,
		},
		"leaf_only_rejects_untrusted_root_via_aia": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, aiaBaseURL string, aiaCertsByPath map[string][]byte) []tls.Certificate {
				t.Helper()
				untrustedInterCert, untrustedInterKey := makeTestCA(t, 23, "Untrusted Intermediate",
					untrustedRootCert, untrustedRootKey, []string{aiaBaseURL + "/untrusted-root.der"},
					validFrom, validUntil)
				aiaCertsByPath["/untrusted-inter.der"] = untrustedInterCert.Raw
				aiaCertsByPath["/untrusted-root.der"] = untrustedRootCert.Raw
				return []tls.Certificate{makeTestLeafCert(t, 24, []string{"*.pvt.site"},
					untrustedInterCert, untrustedInterKey, nil, []string{aiaBaseURL + "/untrusted-inter.der"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 2,
			expectedErrPart: "certificate signed by unknown authority",
		},
		"leaf_only_unrelated_domain_skips_aia_fetch": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 25, []string{"*.example.com"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 0,
			expectedErrPart: "not Server-12704-0a",
			extraErrPart:    "not ca-ontario-so.pvt.site",
		},
		"leaf_only_expired_certificate_skips_aia_fetch": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 26, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					expiredFrom, validFrom)}
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate has expired",
		},
		"leaf_only_rejects_non_http_aia_scheme": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			buildServerCerts: func(t *testing.T, _ string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 27, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{"file:///etc/passwd"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "unsupported AIA URL scheme",
		},
		"leaf_only_rejects_failing_aia_endpoint": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusInternalServerError)
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 28, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "unexpected HTTP status 500",
		},
		"leaf_only_rejects_oversized_aia_response": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				const oversizedBytes = 65 * 1024
				_, _ = writer.Write(bytes.Repeat([]byte("A"), oversizedBytes))
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 29, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/oversized.der"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "exceeds 65536 bytes",
		},
		"leaf_only_rejects_non_ca_aia_certificate": {
			serverName: "Server-12704-0a",
			hostname:   "ca-ontario-so.pvt.site",
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(nonCALeafCert.Certificate[0])
			},
			buildServerCerts: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) []tls.Certificate {
				t.Helper()
				return []tls.Certificate{makeTestLeafCert(t, 30, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/leaf.der"},
					validFrom, validUntil)}
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "no CA certificate found",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var aiaHits atomic.Int32
			aiaCertsByPath := make(map[string][]byte)
			aiaServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				aiaHits.Add(1)
				if testCase.aiaHandler != nil {
					testCase.aiaHandler(writer, request)
					return
				}
				certBytes, ok := aiaCertsByPath[request.URL.Path]
				if !ok {
					writer.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = writer.Write(certBytes)
			}))
			t.Cleanup(aiaServer.Close)

			serverCerts := testCase.buildServerCerts(t, aiaServer.URL, aiaCertsByPath)
			var currentCert atomic.Pointer[tls.Certificate]
			currentCert.Store(&serverCerts[0])

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusOK)
			}))
			server.TLS = &tls.Config{
				MinVersion: tls.VersionTLS12,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return currentCert.Load(), nil
				},
			}
			server.StartTLS()
			t.Cleanup(server.Close)

			client := &http.Client{
				Transport: newPIATransport(trustedPool, testCase.serverName,
					testCase.hostname, aiaServer.Client()),
			}
			t.Cleanup(client.CloseIdleConnections)

			requestsToRun := max(testCase.requestCount, 1)
			for i := range requestsToRun {
				currentCert.Store(&serverCerts[min(i, len(serverCerts)-1)])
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
	parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey,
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

	signerCert := template
	signerKey := key
	if parentCert != nil {
		signerCert = parentCert
		signerKey = parentKey
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(derBytes)
	require.NoError(t, err)

	return cert, key
}

func makeTestLeafCert(t *testing.T, serial int64, dnsNames []string,
	signerCert *x509.Certificate, signerKey *ecdsa.PrivateKey,
	intermediateCert *x509.Certificate, issuingCertificateURLs []string,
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

	derBytes, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	require.NoError(t, err)

	chain := [][]byte{derBytes}
	if intermediateCert != nil {
		chain = append(chain, intermediateCert.Raw)
	}

	return tls.Certificate{
		Certificate: chain,
		PrivateKey:  key,
	}
}
