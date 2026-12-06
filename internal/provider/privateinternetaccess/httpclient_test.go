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

	const testServerName = "Server-12704-0a"

	testCases := map[string]struct {
		serverName         string
		hostname           string
		withAIAClient      bool
		insecureSkipVerify bool
		hasVerifyConn      bool
	}{
		"server_name_only": {
			serverName: testServerName,
		},
		"server_name_equal_to_hostname": {
			serverName: testServerName,
			hostname:   testServerName,
		},
		"server_name_and_regional_hostname": {
			serverName:         testServerName,
			hostname:           "ca-ontario-so.pvt.site",
			insecureSkipVerify: true,
			hasVerifyConn:      true,
		},
		"server_name_only_with_aia_client": {
			serverName:         testServerName,
			withAIAClient:      true,
			insecureSkipVerify: true,
			hasVerifyConn:      true,
		},
		"server_name_and_regional_hostname_with_aia_client": {
			serverName:         testServerName,
			hostname:           "ca-ontario-so.pvt.site",
			withAIAClient:      true,
			insecureSkipVerify: true,
			hasVerifyConn:      true,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var aiaClient *http.Client
			if testCase.withAIAClient {
				aiaClient = &http.Client{Timeout: time.Second}
			}

			piaClient, err := newHTTPClient(testCase.serverName, testCase.hostname, aiaClient)
			require.NoError(t, err)

			piaTransport, ok := piaClient.Transport.(*http.Transport)
			require.True(t, ok)

			subjects := piaTransport.TLSClientConfig.RootCAs.Subjects() //nolint:staticcheck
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

			assert.Equal(t, uint16(tls.VersionTLS12), piaTransport.TLSClientConfig.MinVersion)
			assert.Equal(t, testCase.serverName, piaTransport.TLSClientConfig.ServerName)
			assert.Equal(t, testCase.insecureSkipVerify, piaTransport.TLSClientConfig.InsecureSkipVerify)
			if testCase.hasVerifyConn {
				assert.NotNil(t, piaTransport.TLSClientConfig.VerifyConnection)
			} else {
				assert.Nil(t, piaTransport.TLSClientConfig.VerifyConnection)
			}
		})
	}
}

func Test_makeTLSConfig(t *testing.T) {
	t.Parallel()

	const (
		serverName = "Server-12704-0a"
		hostname   = "ca-ontario-so.pvt.site"
	)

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
		serverName      string
		hostname        string
		withAIAClient   bool
		aiaHandler      func(writer http.ResponseWriter, request *http.Request)
		buildServerCert func(t *testing.T, aiaBaseURL string, aiaCertsByPath map[string][]byte) tls.Certificate
		requestCount    int
		expectedAIAHits int32
		expectedErrPart string
		extraErrPart    string
	}{
		"matches_server_name": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 10, []string{serverName},
					trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)
			},
		},
		"matches_wildcard_regional_hostname_via_intermediate": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 11, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, intermediateCert, nil, validFrom, validUntil)
			},
		},
		"rejects_wildcard_certificate_when_hostname_empty": {
			serverName: serverName,
			hostname:   "",
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 12, []string{"*.pvt.site"},
					trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)
			},
			expectedErrPart: "certificate is valid for *.pvt.site, not " + serverName,
		},
		"rejects_unrelated_domain": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 13, []string{"*.example.com"},
					trustedRootCert, trustedRootKey, nil, nil, validFrom, validUntil)
			},
			expectedErrPart: "not " + serverName,
			extraErrPart:    "not " + hostname,
		},
		"rejects_expired_hostname_certificate": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 14, []string{"*.pvt.site"},
					trustedRootCert, trustedRootKey, nil, nil, expiredFrom, validFrom)
			},
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_hostname_certificate": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 15, []string{"*.pvt.site"},
					untrustedRootCert, untrustedRootKey, nil, nil, validFrom, validUntil)
			},
			expectedErrPart: "certificate signed by unknown authority",
		},
		"rejects_expired_server_name_certificate": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 16, []string{serverName},
					trustedRootCert, trustedRootKey, nil, nil, expiredFrom, validFrom)
			},
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_server_name_certificate": {
			serverName: serverName,
			hostname:   hostname,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 17, []string{serverName},
					untrustedRootCert, untrustedRootKey, nil, nil, validFrom, validUntil)
			},
			expectedErrPart: "certificate signed by unknown authority",
		},
		"leaf_only_fetches_der_aia_intermediate_and_caches": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", "application/pkix-cert")
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 18, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)
			},
			requestCount:    2,
			expectedAIAHits: 1,
		},
		"leaf_only_fetches_pem_aia_intermediate": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				pemBytes := pem.EncodeToMemory(&pem.Block{
					Type:  "CERTIFICATE",
					Bytes: intermediateCert.Raw,
				})
				_, _ = writer.Write(pemBytes)
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 19, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.pem"},
					validFrom, validUntil)
			},
			expectedAIAHits: 1,
		},
		"leaf_only_fetches_multi_level_aia_intermediates": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			buildServerCert: func(t *testing.T, aiaBaseURL string, aiaCertsByPath map[string][]byte) tls.Certificate {
				t.Helper()
				subIntermediateCert, subIntermediateKey := makeTestCA(t, 20, "Trusted Sub Intermediate",
					intermediateCert, intermediateKey, []string{aiaBaseURL + "/level1.der"},
					validFrom, validUntil)
				aiaCertsByPath["/level1.der"] = intermediateCert.Raw
				aiaCertsByPath["/level2.der"] = subIntermediateCert.Raw
				return makeTestLeafCert(t, 21, []string{"*.pvt.site"},
					subIntermediateCert, subIntermediateKey, nil, []string{aiaBaseURL + "/level2.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 2,
		},
		"leaf_only_rejects_untrusted_root_via_aia": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			buildServerCert: func(t *testing.T, aiaBaseURL string, aiaCertsByPath map[string][]byte) tls.Certificate {
				t.Helper()
				untrustedInterCert, untrustedInterKey := makeTestCA(t, 22, "Untrusted Intermediate",
					untrustedRootCert, untrustedRootKey, []string{aiaBaseURL + "/untrusted-root.der"},
					validFrom, validUntil)
				aiaCertsByPath["/untrusted-inter.der"] = untrustedInterCert.Raw
				aiaCertsByPath["/untrusted-root.der"] = untrustedRootCert.Raw
				return makeTestLeafCert(t, 23, []string{"*.pvt.site"},
					untrustedInterCert, untrustedInterKey, nil, []string{aiaBaseURL + "/untrusted-inter.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 2,
			expectedErrPart: "certificate signed by unknown authority",
		},
		"leaf_only_unrelated_domain_skips_aia_fetch": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 24, []string{"*.example.com"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 0,
			expectedErrPart: "not " + serverName,
			extraErrPart:    "not " + hostname,
		},
		"leaf_only_expired_certificate_skips_aia_fetch": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 25, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					expiredFrom, validFrom)
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate has expired",
		},
		"leaf_only_rejects_non_http_aia_scheme": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			buildServerCert: func(t *testing.T, _ string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 26, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{"file:///etc/passwd"},
					validFrom, validUntil)
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "unsupported AIA URL scheme",
		},
		"leaf_only_rejects_failing_aia_endpoint": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusInternalServerError)
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 27, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "unexpected HTTP status 500",
		},
		"leaf_only_rejects_oversized_aia_response": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				const oversizedBytes = 65 * 1024
				_, _ = writer.Write(bytes.Repeat([]byte("A"), oversizedBytes))
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 28, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/oversized.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "exceeds 65536 bytes",
		},
		"leaf_only_rejects_non_ca_aia_certificate": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: true,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(nonCALeafCert.Certificate[0])
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 29, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/leaf.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 1,
			expectedErrPart: "certificate signed by unknown authority",
			extraErrPart:    "no CA certificate found",
		},
		"leaf_only_without_aia_client_fails_cleanly": {
			serverName:    serverName,
			hostname:      hostname,
			withAIAClient: false,
			aiaHandler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(intermediateCert.Raw)
			},
			buildServerCert: func(t *testing.T, aiaBaseURL string, _ map[string][]byte) tls.Certificate {
				t.Helper()
				return makeTestLeafCert(t, 30, []string{"*.pvt.site"},
					intermediateCert, intermediateKey, nil, []string{aiaBaseURL + "/intermediate.der"},
					validFrom, validUntil)
			},
			expectedAIAHits: 0,
			expectedErrPart: "certificate signed by unknown authority",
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

			serverCert := testCase.buildServerCert(t, aiaServer.URL, aiaCertsByPath)

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusOK)
			}))
			server.TLS = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{serverCert},
			}
			server.StartTLS()
			t.Cleanup(server.Close)

			var aiaClient *http.Client
			if testCase.withAIAClient {
				aiaClient = aiaServer.Client()
			}

			client := &http.Client{
				Transport: &http.Transport{
					DisableKeepAlives: true,
					TLSClientConfig: makeTLSConfig(trustedPool, testCase.serverName,
						testCase.hostname, aiaClient),
				},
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
			}

			assert.Equal(t, testCase.expectedAIAHits, aiaHits.Load())
		})
	}

	t.Run("rejects_missing_peer_certificates", func(t *testing.T) {
		t.Parallel()

		tlsConfig := makeTLSConfig(trustedPool, serverName, hostname, nil)
		require.NotNil(t, tlsConfig.VerifyConnection)
		err := tlsConfig.VerifyConnection(tls.ConnectionState{})
		assert.ErrorContains(t, err, "no peer certificates presented")
	})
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
