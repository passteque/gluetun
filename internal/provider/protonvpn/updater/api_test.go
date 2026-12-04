package updater

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	srp "github.com/ProtonMail/go-srp"
	"github.com/golang/mock/gomock"
	"github.com/pquerna/otp/totp"
	"github.com/qdm12/gluetun/internal/provider/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testSRPVersion   = 4
	testSRPBitLength = 2048
	testUsername     = "jakubqa"
	testPassword     = "abc123"
	testSaltB64      = "yKlc5/CvObfoiw=="
	testSRPSession   = "a1b2c3d4"
	testUID          = "c54b0e2c5e6a4f8b9d0e1f2a3b4c5d6e"
	// testAccessToken is the access token returned by the authentication
	// endpoint, and testTwoFAAccessToken the one returned by the two-factor
	// authentication endpoint when it replaces it.
	testAccessToken       = "auth-access-token"       //nolint:gosec
	testTwoFAAccessToken  = "two-factor-access-token" //nolint:gosec
	testTOTPSecret        = "JBSWY3DPEHPK3PXP"        //nolint:gosec
	testTOTPSecretOther   = "JBSWY3DPEHPK3PXS"        //nolint:gosec
	testTOTPSecretLower   = "jbswy3dpehpk3pxp"        //nolint:gosec
	testTOTPSecretSpaces  = "JBSWY3DP EHPK3PXP"       //nolint:gosec
	testTOTPSecretHyphens = "JBSW-Y3DP-EHPK-3PXP"     //nolint:gosec
	testVerificationToken = "test-verification-token" //nolint:gosec
)

// testModulusClearSign is a PGP clear-signed SRP modulus signed by Proton's
// public key, taken from the ProtonMail/go-srp tests.
//
//nolint:lll
const testModulusClearSign = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----`

// newSRPTestServer creates a Proton SRP server for the test credentials and
// returns it along with its base64-encoded challenge.
func newSRPTestServer(t *testing.T) (server *srp.Server, challenge string) {
	t.Helper()

	// The SRP server expects the verifier v = 2^x mod N, where x is the
	// password hash. It is computed with a dummy server ephemeral since the
	// verifier does not depend on it.
	dummyChallenge := base64.StdEncoding.EncodeToString(make([]byte, 256))
	srpAuth, err := srp.NewAuth(testSRPVersion, testUsername, []byte(testPassword),
		testSaltB64, testModulusClearSign, dummyChallenge)
	require.NoError(t, err)
	verifier, err := srpAuth.GenerateVerifier(testSRPBitLength)
	require.NoError(t, err)

	server, err = srp.NewServerFromSigned(testModulusClearSign, verifier, testSRPBitLength)
	require.NoError(t, err)

	serverEphemeral, err := server.GenerateChallenge()
	require.NoError(t, err)

	return server, base64.StdEncoding.EncodeToString(serverEphemeral)
}

// generateTestProofs generates the SRP proofs for the test credentials
// against the given base64-encoded challenge.
func generateTestProofs(t *testing.T, challenge string) (proofs *srp.Proofs) {
	t.Helper()

	srpAuth, err := srp.NewAuth(testSRPVersion, testUsername, []byte(testPassword),
		testSaltB64, testModulusClearSign, challenge)
	require.NoError(t, err)

	proofs, err = srpAuth.GenerateProofs(testSRPBitLength)
	require.NoError(t, err)

	return proofs
}

// testProtonAPI is a minimal mock of the Proton VPN API gateway endpoints
// used by the apiClient authentication flow.
type testProtonAPI struct {
	// twoFAMask is returned in the `TwoFactor` and `2FA.Enabled` fields of the
	// auth response.
	twoFAMask uint
	// totpSecret is the secret registered on the account, used to validate the
	// submitted TOTP code.
	totpSecret string
	// scopes is returned by the authentication endpoint. Without two-factor
	// authentication, it must contain the "vpn" scope to be able to fetch the
	// servers.
	scopes []string
	// twoFAScopes is returned by the two-factor authentication endpoint, and
	// holds the scopes of the access token once two-factor authentication
	// completed.
	twoFAScopes []string
	// authChallengeRequests is the number of auth requests that should receive
	// a human verification challenge.
	authChallengeRequests int
	// authWithoutAccessToken makes the authentication endpoint return a success
	// code with no access token.
	authWithoutAccessToken bool
	// twoFARejectWith200 makes the two-factor endpoint respond with HTTP 200
	// and an error code, like Proton does for an invalid code.
	twoFARejectWith200 bool
	// twoFAWithoutAccessToken makes the two-factor endpoint not return an
	// access token, like current Proton does (the token scopes are upgraded
	// server-side and the token itself does not change).
	twoFAWithoutAccessToken bool
	// expectedBearerToken is the bearer token the logical servers endpoint
	// accepts, and sends a 401 error for any other one, like the real API.
	expectedBearerToken string
	// mu protects authChallengeRequests and challenged.
	mu sync.Mutex
	// challenged reports whether a challenge was served, so the retried
	// request can be checked for the verification headers.
	challenged bool
}

// takeChallenge reports whether the next auth request should receive a human
// verification challenge, and consumes it.
func (api *testProtonAPI) takeChallenge() (take bool) {
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.authChallengeRequests > 0 {
		api.authChallengeRequests--
		api.challenged = true
		take = true
	}
	return take
}

// wasChallenged reports whether a challenge was served so far.
func (api *testProtonAPI) wasChallenged() (challenged bool) {
	api.mu.Lock()
	defer api.mu.Unlock()
	return api.challenged
}

func (api *testProtonAPI) handler(t *testing.T, srpServer *srp.Server) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth", api.handleAuth(t, srpServer))
	mux.HandleFunc("POST /api/auth/2fa", api.handleAuth2FA(t))
	mux.HandleFunc("GET /api/vpn/v1/logicals", api.handleLogicals(t))
	return mux
}

// handleAuth validates the SRP proofs and responds like the Proton API,
// reporting the configured two-factor authentication status.
func (api *testProtonAPI) handleAuth(t *testing.T, srpServer *srp.Server) http.HandlerFunc {
	t.Helper()
	return func(writer http.ResponseWriter, request *http.Request) {
		defer request.Body.Close()

		// Simulate a human verification challenge.
		if api.takeChallenge() {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"Code":  9001,
				"Error": "For security reasons, please complete CAPTCHA.",
				"Details": map[string]any{
					"HumanVerificationToken":   testVerificationToken,
					"HumanVerificationMethods": []string{"captcha"},
					"WebUrl":                   "https://verify.proton.me/?methods=captcha&token=" + testVerificationToken,
				},
			})
			return
		}

		// A retried request after a challenge must carry the human
		// verification token headers.
		if api.wasChallenged() {
			assert.Equal(t, testVerificationToken,
				request.Header.Get("x-pm-human-verification-token"))
			assert.Equal(t, "captcha",
				request.Header.Get("x-pm-human-verification-token-type"))
		}

		var body struct {
			ClientEphemeral string `json:"ClientEphemeral"`
			ClientProof     string `json:"ClientProof"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		clientEphemeral, err := base64.StdEncoding.DecodeString(body.ClientEphemeral)
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		clientProof, err := base64.StdEncoding.DecodeString(body.ClientProof)
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}

		serverProof, err := srpServer.VerifyProofs(clientEphemeral, clientProof)
		if err != nil {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}

		// The authentication request carries no session credentials.
		assert.Empty(t, request.Header.Get("Authorization"))

		responseBody := map[string]any{
			"Code":        1000,
			"UID":         testUID,
			"Scopes":      api.scopes,
			"ServerProof": base64.StdEncoding.EncodeToString(serverProof),
			"TwoFactor":   api.twoFAMask,
			"2FA": map[string]any{
				"Enabled": api.twoFAMask,
				"FIDO2":   nil,
				"TOTP":    api.twoFAMask & 1,
			},
		}
		if !api.authWithoutAccessToken {
			responseBody["AccessToken"] = testAccessToken
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(responseBody)
	}
}

// handleAuth2FA validates the submitted TOTP code against the account secret
// and returns the scopes of the access token on success.
func (api *testProtonAPI) handleAuth2FA(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(writer http.ResponseWriter, request *http.Request) {
		defer request.Body.Close()

		// The two-factor request authenticates with the access token returned
		// by the authentication endpoint.
		assert.Equal(t, "Bearer "+testAccessToken, request.Header.Get("Authorization"))
		assert.Equal(t, testUID, request.Header.Get("x-pm-uid"))

		if api.twoFARejectWith200 {
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"Code":    8002,
				"Error":   "invalid two-factor code",
				"Details": map[string]string{"TwoFactorCode": "The provided code is invalid."},
			})
			return
		}

		var body struct {
			TwoFactorCode string `json:"TwoFactorCode"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}

		if !totp.Validate(body.TwoFactorCode, api.totpSecret) {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"Code":    8002,
				"Error":   "invalid two-factor code",
				"Details": map[string]string{"TwoFactorCode": "The provided code is invalid."},
			})
			return
		}

		responseBody := map[string]any{
			"Code":   1000,
			"UID":    testUID,
			"Scopes": api.twoFAScopes,
		}
		if !api.twoFAWithoutAccessToken {
			responseBody["AccessToken"] = testTwoFAAccessToken
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(responseBody)
	}
}

// handleLogicals serves the logical servers endpoint, rejecting any access
// token it does not expect, like the real API does when the token does not
// hold the "vpn" scope.
func (api *testProtonAPI) handleLogicals(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(writer http.ResponseWriter, request *http.Request) {
		expectedBearer := "Bearer " + api.expectedBearerToken
		if bearer := request.Header.Get("Authorization"); bearer != expectedBearer {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusUnauthorized)
			_, _ = writer.Write([]byte(`{"Code":401,"Error":"Invalid access token","Details":{}}`))
			return
		}
		assert.Equal(t, testUID, request.Header.Get("x-pm-uid"))
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"LogicalServers":[]}`))
	}
}

// warningContaining is a gomock matcher matching a warning string containing
// the given substring.
type warningContaining struct {
	substring string
}

func (m warningContaining) Matches(x any) bool {
	value, isString := x.(string)
	return isString && strings.Contains(value, m.substring)
}

func (m warningContaining) String() string {
	return "string containing " + m.substring
}

func Test_APIClient_Auth(t *testing.T) {
	t.Parallel()
	// A TOTP code valid for the other secret, hence invalid for the test
	// account regardless of when it is validated.
	invalidTOTPCode, err := totp.GenerateCode(testTOTPSecretOther, time.Now())
	require.NoError(t, err)

	testCases := map[string]struct {
		twoFAMask uint
		// totpSecret is the secret the client generates the TOTP code from.
		totpSecret string
		// totpCode is the user-provided 6-digit temporary code.
		totpCode string
		// useValidTOTPCode makes the subtest generate a fresh TOTP code for
		// the test account as late as possible before the authentication
		// request: a TOTP code is only valid during its 30-second period
		// plus one period of skew, so a code generated at the start of the
		// test would be stale by the time a subtest running late on a loaded
		// machine submits it to the two-factor endpoint.
		useValidTOTPCode        bool
		authScopes              []string
		twoFAScopes             []string
		challengeAuthRequests   int
		authWithoutAccessToken  bool
		twoFARejectWith200      bool
		twoFAWithoutAccessToken bool
		expectedWarnings        int
		expectedErr             string
		expectedAccessToken     string
	}{
		"2FA_disabled": {
			expectedAccessToken: testAccessToken,
		},
		"2FA_disabled_and_human_verification_challenge_solved": {
			challengeAuthRequests: 1,
			expectedWarnings:      1,
			expectedAccessToken:   testAccessToken,
		},
		"2FA_disabled_and_human_verification_challenge_not_solved": {
			challengeAuthRequests: 99,
			expectedWarnings:      1,
			expectedErr:           "Unprocessable Entity",
		},
		"2FA_disabled_and_no_access_token_in_response": {
			authWithoutAccessToken: true,
			expectedErr:            "access token is empty in auth response",
		},
		"2FA_disabled_and_account_without_VPN_scope": {
			authScopes:  []string{"self", "parent", "user"},
			expectedErr: "VPN scope not found in scopes",
		},
		"2FA_TOTP_enabled_new_access_token_from_two_factor_response": {
			twoFAMask:           1,
			totpSecret:          testTOTPSecret,
			expectedAccessToken: testTwoFAAccessToken,
		},
		"2FA_TOTP_enabled_access_token_kept": {
			// Current Proton behavior: the two-factor endpoint upgrades the
			// access token scopes server-side and returns no new token, so the
			// one from the authentication response is kept.
			twoFAMask:               1,
			totpSecret:              testTOTPSecret,
			twoFAWithoutAccessToken: true,
			expectedAccessToken:     testAccessToken,
		},
		"2FA_TOTP_enabled_and_two_factor_response_without_VPN_scope": {
			twoFAMask:   1,
			totpSecret:  testTOTPSecret,
			twoFAScopes: []string{"self", "parent", "user"},
			expectedErr: "VPN scope not found in scopes",
		},
		"2FA_TOTP_enabled_and_no_TOTP_secret_or_code": {
			twoFAMask:   1,
			expectedErr: "please set the TOTP secret or provide the 6-digit TOTP code",
		},
		"2FA_TOTP_enabled_temporary_code_provided": {
			twoFAMask:           1,
			useValidTOTPCode:    true,
			expectedAccessToken: testTwoFAAccessToken,
		},
		"2FA_TOTP_enabled_temporary_code_and_secret_secret_takes_precedence": {
			twoFAMask:           1,
			totpSecret:          testTOTPSecret,
			totpCode:            invalidTOTPCode,
			expectedAccessToken: testTwoFAAccessToken,
		},
		"2FA_TOTP_enabled_temporary_code_malformed": {
			twoFAMask:   1,
			totpCode:    "12345",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
		"2FA_TOTP_enabled_temporary_code_invalid": {
			twoFAMask:   1,
			totpCode:    invalidTOTPCode,
			expectedErr: "invalid two-factor code",
		},
		"2FA_TOTP_enabled_and_invalid_TOTP_secret": {
			twoFAMask:   1,
			totpSecret:  testTOTPSecret[:8] + "0" + testTOTPSecret[8:],
			expectedErr: "generating TOTP code",
		},
		"2FA_TOTP_enabled_and_different_TOTP_secret": {
			twoFAMask:   1,
			totpSecret:  testTOTPSecretOther,
			expectedErr: "invalid two-factor code",
		},
		"2FA_TOTP_enabled_and_two_factor_rejected_with_success_status": {
			twoFAMask:          1,
			totpSecret:         testTOTPSecret,
			twoFARejectWith200: true,
			expectedErr:        "response code 8002 is not expected success code 1000",
		},
		"2FA_FIDO2_enabled_and_TOTP_secret_set": {
			twoFAMask:   2,
			totpSecret:  testTOTPSecret,
			expectedErr: "FIDO2 two-factor authentication is enabled",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srpServer, challenge := newSRPTestServer(t)
			proofs := generateTestProofs(t, challenge)

			authScopes := testCase.authScopes
			if authScopes == nil {
				authScopes = []string{"self", "parent", "user", "vpn"}
			}
			twoFAScopes := testCase.twoFAScopes
			if twoFAScopes == nil {
				twoFAScopes = authScopes
			}

			testAPI := &testProtonAPI{
				twoFAMask:               testCase.twoFAMask,
				totpSecret:              testTOTPSecret,
				scopes:                  authScopes,
				twoFAScopes:             twoFAScopes,
				authChallengeRequests:   testCase.challengeAuthRequests,
				authWithoutAccessToken:  testCase.authWithoutAccessToken,
				twoFARejectWith200:      testCase.twoFARejectWith200,
				twoFAWithoutAccessToken: testCase.twoFAWithoutAccessToken,
				expectedBearerToken:     testCase.expectedAccessToken,
			}
			server := httptest.NewServer(testAPI.handler(t, srpServer))
			defer server.Close()

			ctrl := gomock.NewController(t)
			warner := common.NewMockWarner(ctrl)
			if testCase.expectedWarnings > 0 {
				warner.EXPECT().Warn(warningContaining{substring: testVerificationToken}).
					Times(testCase.expectedWarnings)
			}

			client := &apiClient{
				apiURLBase: server.URL + "/api",
				httpClient: server.Client(),
				appVersion: "linux-vpn-gui@1.2.3",
				userAgent:  "test",
				warner:     warner,
				// Keep the human verification wait short for the tests.
				humanVerificationWait: 10 * time.Millisecond,
			}

			totpCode := testCase.totpCode
			if testCase.useValidTOTPCode {
				var err error
				totpCode, err = totp.GenerateCode(testTOTPSecret, time.Now())
				require.NoError(t, err)
				require.True(t, totp.Validate(totpCode, testTOTPSecret))
			}

			authSession, err := client.auth(t.Context(), testUsername,
				testSRPSession, testCase.totpSecret, totpCode, proofs)

			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, session{
				uid:         testUID,
				accessToken: testCase.expectedAccessToken,
			}, authSession)

			// The session must be usable to fetch the logical servers.
			data, err := client.fetchServers(t.Context(), authSession)
			require.NoError(t, err)
			assert.Empty(t, data.LogicalServers)
		})
	}
}

func Test_APIClient_FetchServers(t *testing.T) {
	t.Parallel()

	ipv4, err := netip.ParseAddr("84.17.63.8")
	require.NoError(t, err)
	ipv6, err := netip.ParseAddr("2a02:6ea0:d702::10")
	require.NoError(t, err)
	ipv4Only, err := netip.ParseAddr("1.2.3.4")
	require.NoError(t, err)
	ipv6Only, err := netip.ParseAddr("2001:db8::1")
	require.NoError(t, err)

	testCases := map[string]struct {
		serversJSON string
		expected    []physicalServer
	}{
		"ipv4_and_ipv6_entry_addresses": {
			//nolint:lll
			serversJSON: `[{"EntryIP":"84.17.63.8","EntryIPv6":"2a02:6ea0:d702::10","ExitIP":"84.17.63.8","Domain":"node-us-58.protonvpn.net","X25519PublicKey":"test-key","Status":1}]`,
			expected: []physicalServer{
				{
					EntryIP: ipv4, EntryIPv6: ipv6, ExitIP: ipv4,
					Domain: "node-us-58.protonvpn.net", X25519PublicKey: "test-key", Status: 1,
				},
			},
		},
		"ipv4_only_entry_address": {
			serversJSON: `[{"EntryIP":"1.2.3.4","ExitIP":"1.2.3.4",` +
				`"Domain":"node-us-59.protonvpn.net","X25519PublicKey":"test-key","Status":1}]`,
			expected: []physicalServer{
				{
					EntryIP: ipv4Only, ExitIP: ipv4Only,
					Domain: "node-us-59.protonvpn.net", X25519PublicKey: "test-key", Status: 1,
				},
			},
		},
		"ipv6_only_entry_address": {
			serversJSON: `[{"EntryIPv6":"2001:db8::1","ExitIP":"1.2.3.4",` +
				`"Domain":"node-us-60.protonvpn.net","X25519PublicKey":"test-key","Status":1}]`,
			expected: []physicalServer{
				{
					EntryIPv6: ipv6Only, ExitIP: ipv4Only,
					Domain: "node-us-60.protonvpn.net", X25519PublicKey: "test-key", Status: 1,
				},
			},
		},
		"null_entry_addresses": {
			serversJSON: `[{"EntryIP":null,"EntryIPv6":null,"ExitIP":"1.2.3.4",` +
				`"Domain":"node-us-61.protonvpn.net","X25519PublicKey":"test-key","Status":1}]`,
			expected: []physicalServer{
				{
					ExitIP: ipv4Only,
					Domain: "node-us-61.protonvpn.net", X25519PublicKey: "test-key", Status: 1,
				},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logicalsJSON := `{"LogicalServers":[{"Name":"US#81","ExitCountry":"US",` +
				`"Servers":` + testCase.serversJSON + `,"Features":8,"Tier":2}]}`

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				assert.Equal(t, http.MethodGet, request.Method)
				assert.Equal(t, "/api/vpn/v1/logicals", request.URL.Path)
				assert.Equal(t, "1", request.URL.Query().Get("WithIpV6"))
				assert.Equal(t, "Bearer "+testAccessToken, request.Header.Get("Authorization"))
				assert.Equal(t, testUID, request.Header.Get("x-pm-uid"))
				writer.Header().Set("Content-Type", "application/json")
				_, _ = writer.Write([]byte(logicalsJSON))
			}))
			defer server.Close()

			client := &apiClient{
				apiURLBase: server.URL + "/api",
				httpClient: server.Client(),
			}

			data, err := client.fetchServers(t.Context(),
				session{uid: testUID, accessToken: testAccessToken})
			require.NoError(t, err)
			require.Len(t, data.LogicalServers, 1)
			assert.Equal(t, testCase.expected, data.LogicalServers[0].Servers)
		})
	}
}

func TestIpToServers(t *testing.T) {
	t.Parallel()

	ipv4 := netip.MustParseAddr("84.17.63.8")
	ipv6 := netip.MustParseAddr("2a02:6ea0:d702::10")
	ipv6Other := netip.MustParseAddr("2001:db8::2")

	testCases := map[string]struct {
		entryIPv4   netip.Addr
		entryIPv6   netip.Addr
		expectedIPs []netip.Addr
	}{
		"ipv4_and_ipv6_entry_addresses": {
			entryIPv4:   ipv4,
			entryIPv6:   ipv6,
			expectedIPs: []netip.Addr{ipv4, ipv6},
		},
		"ipv4_only_entry_address": {
			entryIPv4:   ipv4,
			expectedIPs: []netip.Addr{ipv4},
		},
		"ipv6_only_entry_address": {
			entryIPv6:   ipv6,
			expectedIPs: []netip.Addr{ipv6},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ipToServer := make(ipToServers)
			ipToServer.add("Country", "Region", "City", "name", "hostname", "pubkey",
				false, testCase.entryIPv4, testCase.entryIPv6, features{})

			servers := ipToServer.toServersSlice()
			require.Len(t, servers, 2)
			assert.Equal(t, testCase.expectedIPs, servers[0].IPs)
			assert.Equal(t, testCase.expectedIPs, servers[1].IPs)
		})
	}

	t.Run("same_entry_address_added_once", func(t *testing.T) {
		t.Parallel()

		ipToServer := make(ipToServers)
		ipToServer.add("Country", "Region", "City", "name", "hostname", "pubkey",
			false, ipv4, ipv6, features{})
		ipToServer.add("Country", "Region", "City", "name", "hostname", "pubkey",
			false, ipv4, ipv6Other, features{})

		assert.Equal(t, 1, len(ipToServer))
	})
}

func TestNormalizeTOTPSecret(t *testing.T) {
	t.Parallel()
	testCases := map[string]struct {
		secret      string
		expected    string
		expectedErr string
	}{
		"plain_base32_secret": {
			secret:   testTOTPSecret,
			expected: testTOTPSecret,
		},
		"lowercase_base32_secret": {
			secret:   testTOTPSecretLower,
			expected: testTOTPSecretLower,
		},
		"secret_with_spaces": {
			secret:   testTOTPSecretSpaces,
			expected: testTOTPSecret,
		},
		"secret_with_hyphens": {
			secret:   testTOTPSecretHyphens,
			expected: testTOTPSecret,
		},
		"secret_with_surrounding_spaces": {
			secret:   "  " + testTOTPSecret + "  ",
			expected: testTOTPSecret,
		},
		"secret_with_newlines": {
			secret:   testTOTPSecret[:8] + "\n" + testTOTPSecret[8:],
			expected: testTOTPSecret,
		},
		"secret_with_non_breaking_spaces": {
			secret:   testTOTPSecret[:8] + "\u00A0" + testTOTPSecret[8:],
			expected: testTOTPSecret,
		},
		"secret_with_underscores": {
			secret:   testTOTPSecret[:8] + "_" + testTOTPSecret[8:],
			expected: testTOTPSecret,
		},
		"secret_with_base32_padding": {
			secret:   testTOTPSecret + "====",
			expected: testTOTPSecret,
		},
		"secret_with_secret_prefix": {
			secret:   "secret=" + testTOTPSecret,
			expected: testTOTPSecret,
		},
		"otpauth_URL": {
			secret:   "otpauth://totp/Proton:alice@example.com?secret=" + testTOTPSecret + "&issuer=Proton",
			expected: testTOTPSecret,
		},
		"empty_secret": {
			secret:   "",
			expected: "",
		},
		"secret_with_only_non_base32_characters": {
			secret:   "!!",
			expected: "",
		},
		"secret_with_invalid_base32_digits": {
			secret:      testTOTPSecret[:8] + "0" + testTOTPSecret[8:],
			expectedErr: "not part of the base32 alphabet",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			normalized, err := normalizeTOTPSecret(testCase.secret)
			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, testCase.expected, normalized)
		})
	}
}

func TestGenerateTOTPCode(t *testing.T) {
	t.Parallel()
	// A fixed time in the middle of a 30-second TOTP period so that the
	// expected code can be computed deterministically.
	const testTimeUnix = 1735732815
	now := time.Unix(testTimeUnix, 0)
	expectedCode, err := totp.GenerateCode(testTOTPSecret, now)
	require.NoError(t, err)

	testCases := map[string]struct {
		secret      string
		expected    string
		expectedErr string
	}{
		"base32_secret": {
			secret:   testTOTPSecret,
			expected: expectedCode,
		},
		"base32_secret_with_spaces": {
			secret:   testTOTPSecretSpaces,
			expected: expectedCode,
		},
		"base32_secret_with_newlines": {
			secret:   testTOTPSecret[:8] + "\n" + testTOTPSecret[8:],
			expected: expectedCode,
		},
		"otpauth_URL": {
			secret:   "otpauth://totp/Proton:alice@example.com?secret=" + testTOTPSecret + "&issuer=Proton",
			expected: expectedCode,
		},
		"empty_secret": {
			secret:      "",
			expectedErr: "TOTP secret is empty",
		},
		"whitespace_only_secret": {
			secret:      "  \t ",
			expectedErr: "TOTP secret is empty",
		},
		"secret_with_only_non_base32_characters": {
			secret:      "!!",
			expectedErr: "TOTP secret is empty",
		},
		"secret_with_invalid_base32_digits": {
			secret:      testTOTPSecret[:8] + "0" + testTOTPSecret[8:],
			expectedErr: "not part of the base32 alphabet",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			code, err := generateTOTPCode(testCase.secret, now)

			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, testCase.expected, code)
		})
	}
}

func TestNormalizeTOTPCode(t *testing.T) {
	t.Parallel()
	testCases := map[string]struct {
		code        string
		expected    string
		expectedErr string
	}{
		"6_digits": {
			code:     "123456",
			expected: "123456",
		},
		"6_digits_with_surrounding_spaces": {
			code:     "  123456  ",
			expected: "123456",
		},
		"6_digits_with_newline": {
			code:     "12345\n6",
			expected: "123456",
		},
		"too_short": {
			code:        "12345",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
		"too_long": {
			code:        "1234567",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
		"letters": {
			code:        "abcdef",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
		"mixed_digits_and_letters": {
			code:        "12345a",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
		"empty": {
			code:        "",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
		"whitespace_only": {
			code:        "   ",
			expectedErr: "the TOTP code must be the 6-digit temporary code",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			normalized, err := normalizeTOTPCode(testCase.code)
			if testCase.expectedErr != "" {
				assert.ErrorContains(t, err, testCase.expectedErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, testCase.expected, normalized)
		})
	}
}
