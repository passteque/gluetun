package privateinternetaccess

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"net/http/httptest"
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
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			piaClient, err := newHTTPClient(testCase.serverName, testCase.hostname)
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
		nil, nil, validFrom, validUntil)
	intermediateCert, intermediateKey := makeTestCA(t, 2, "Trusted Test Intermediate",
		trustedRootCert, trustedRootKey, validFrom, validUntil)
	untrustedRootCert, untrustedRootKey := makeTestCA(t, 3, "Untrusted Test Root",
		nil, nil, validFrom, validUntil)

	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(trustedRootCert)

	testCases := map[string]struct {
		serverName      string
		hostname        string
		serverCert      tls.Certificate
		expectedErrPart string
		extraErrPart    string
	}{
		"matches_server_name": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 10, []string{serverName},
				trustedRootCert, trustedRootKey, nil, validFrom, validUntil),
		},
		"matches_wildcard_regional_hostname_via_intermediate": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 11, []string{"*.pvt.site"},
				intermediateCert, intermediateKey, intermediateCert, validFrom, validUntil),
		},
		"rejects_wildcard_certificate_when_hostname_empty": {
			serverName: serverName,
			hostname:   "",
			serverCert: makeTestLeafCert(t, 12, []string{"*.pvt.site"},
				trustedRootCert, trustedRootKey, nil, validFrom, validUntil),
			expectedErrPart: "certificate is valid for *.pvt.site, not " + serverName,
		},
		"rejects_unrelated_domain": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 13, []string{"*.example.com"},
				trustedRootCert, trustedRootKey, nil, validFrom, validUntil),
			expectedErrPart: "not " + serverName,
			extraErrPart:    "not " + hostname,
		},
		"rejects_expired_hostname_certificate": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 14, []string{"*.pvt.site"},
				trustedRootCert, trustedRootKey, nil, expiredFrom, validFrom),
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_hostname_certificate": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 15, []string{"*.pvt.site"},
				untrustedRootCert, untrustedRootKey, nil, validFrom, validUntil),
			expectedErrPart: "certificate signed by unknown authority",
		},
		"rejects_expired_server_name_certificate": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 16, []string{serverName},
				trustedRootCert, trustedRootKey, nil, expiredFrom, validFrom),
			expectedErrPart: "certificate has expired",
		},
		"rejects_untrusted_server_name_certificate": {
			serverName: serverName,
			hostname:   hostname,
			serverCert: makeTestLeafCert(t, 17, []string{serverName},
				untrustedRootCert, untrustedRootKey, nil, validFrom, validUntil),
			expectedErrPart: "certificate signed by unknown authority",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusOK)
			}))
			server.TLS = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{testCase.serverCert},
			}
			server.StartTLS()
			t.Cleanup(server.Close)

			client := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: makeTLSConfig(trustedPool, testCase.serverName, testCase.hostname),
				},
			}
			t.Cleanup(client.CloseIdleConnections)

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)

			response, err := client.Do(request)
			if testCase.expectedErrPart != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, testCase.expectedErrPart)
				if testCase.extraErrPart != "" {
					assert.ErrorContains(t, err, testCase.extraErrPart)
				}
				return
			}

			require.NoError(t, err)
			t.Cleanup(func() { _ = response.Body.Close() })
			assert.Equal(t, http.StatusOK, response.StatusCode)
		})
	}

	t.Run("rejects_missing_peer_certificates", func(t *testing.T) {
		t.Parallel()

		tlsConfig := makeTLSConfig(trustedPool, serverName, hostname)
		require.NotNil(t, tlsConfig.VerifyConnection)
		err := tlsConfig.VerifyConnection(tls.ConnectionState{})
		assert.ErrorContains(t, err, "no peer certificates presented")
	})
}

func makeTestCA(t *testing.T, serial int64, commonName string,
	parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey,
	notBefore, notAfter time.Time,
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
	intermediateCert *x509.Certificate, notBefore, notAfter time.Time,
) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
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
