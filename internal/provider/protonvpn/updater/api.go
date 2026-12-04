package updater

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	srp "github.com/ProtonMail/go-srp"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/qdm12/gluetun/internal/provider/common"
)

// apiClient is a minimal Proton VPN API client which can handle all the
// oddities of Proton's authentication flow they want to keep hidden
// from the public.
type apiClient struct {
	apiURLBase string
	httpClient *http.Client
	appVersion string
	userAgent  string
	warner     common.Warner
	// humanVerificationWait is the duration to wait after Proton asks for
	// a human verification, for the user to complete it in a browser.
	humanVerificationWait time.Duration
}

// newAPIClient returns an [apiClient] with sane defaults matching Proton's
// insane expectations.
// The announced application version is the one of the official Linux client,
// read from Proton's apt repository with [fetchLinuxClientVersion], since the
// VPN API gateway refuses outdated client versions.
func newAPIClient(ctx context.Context, httpClient *http.Client, warner common.Warner) *apiClient {
	const (
		// The gateway only answers clients announcing themselves with a VPN
		// client application version, in the form
		// <platform>-vpn-<flavor>@<version>, and rejects outdated ones with
		// error code 5003. The official Linux client announces itself as
		// linux-vpn-gui, see ClientTypeMetadata(type="gui") in
		// github.com/ProtonVPN/proton-vpn-gtk-app.
		appVersionFormat = "linux-vpn-gui@%s"
		// The official Linux client announces itself as
		// ProtonVPN/<version> (Linux; <distribution id>/<distribution version>).
		userAgentFormat = "ProtonVPN/%s (Linux; Debian/12)"
		// Version published on 2026-12-04, used when the apt repository cannot
		// be reached. Bump it if the gateway starts rejecting it with error
		// code 5003.
		fallbackClientVersion = "6.2.0"
	)
	const defaultHumanVerificationWait = 20 * time.Second

	clientVersion := fallbackClientVersion
	fetchedVersion, err := fetchLinuxClientVersion(ctx, httpClient, aptIndexURL)
	if err != nil {
		warner.Warn("cannot get the Proton VPN Linux client version from the apt repository, " +
			"falling back on version " + fallbackClientVersion + ": " + err.Error())
	} else {
		clientVersion = fetchedVersion
	}

	return &apiClient{
		apiURLBase:            "https://vpn-api.proton.me",
		httpClient:            httpClient,
		appVersion:            fmt.Sprintf(appVersionFormat, clientVersion),
		userAgent:             fmt.Sprintf(userAgentFormat, clientVersion),
		warner:                warner,
		humanVerificationWait: defaultHumanVerificationWait,
	}
}

// session holds the credentials of an authenticated Proton VPN session.
// The access token is only valid for the scopes granted at authentication
// time (Proton expires it after 30 days), and is sent as a bearer token in
// the Authorization header of each authenticated request.
type session struct {
	uid         string
	accessToken string
}

// request executes the request returned by newRequest and transparently
// handles Proton's human verification challenge (HTTP 422 with error code
// 9001).
//
// When challenged, the user is asked to open the verification URL in a
// browser to complete the verification, the client waits, then retries the
// request once with the human verification token headers.
//
// The verification is attached to the session, so the request must be
// retried within the same session: newRequest must return a fresh request
// carrying the same data on each call.
func (c *apiClient) request(ctx context.Context, newRequest func() (*http.Request, error)) (
	response *http.Response, err error,
) {
	request, err := newRequest()
	if err != nil {
		return nil, err
	}
	response, body, err := c.doRequest(request)
	if err != nil {
		return nil, err
	}

	verification, isChallenge := humanVerificationFromResponse(response, body)
	if !isChallenge {
		return response, nil
	}

	c.warner.Warn("Proton is asking for human verification to continue authentication, " +
		"please open the following URL in a browser and complete it: " + verification.webURL +
		". The process will retry with this verification complete automatically in " +
		c.humanVerificationWait.String())

	timer := time.NewTimer(c.humanVerificationWait)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, ctx.Err()
	case <-timer.C:
	}

	request, err = newRequest()
	if err != nil {
		return nil, err
	}
	const (
		// Header names, not credentials.
		humanVerificationTokenHeader     = "x-pm-human-verification-token"      //nolint:gosec
		humanVerificationTokenTypeHeader = "x-pm-human-verification-token-type" //nolint:gosec
	)
	request.Header.Set(humanVerificationTokenHeader, verification.token)
	request.Header.Set(humanVerificationTokenTypeHeader, verification.tokenType)

	response, _, err = c.doRequest(request)
	return response, err
}

// doRequest performs the request and reads the response body, restoring it
// for the caller, since Proton answers the human verification challenge with
// the data in the response body.
func (c *apiClient) doRequest(request *http.Request) (
	response *http.Response, body []byte, err error,
) {
	defer func() {
		if response != nil {
			_ = response.Body.Close()
		}
	}()
	// The request URL is hardcoded at the call sites, never user input.
	response, err = c.httpClient.Do(request)
	if err != nil {
		return nil, nil, err
	}

	body, err = io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("reading response body: %w", err)
	}
	// Restore the body for the caller.
	response.Body = io.NopCloser(bytes.NewReader(body))

	return response, body, nil
}

// humanVerification carries the data of a Proton human verification
// challenge.
type humanVerification struct {
	token     string
	tokenType string
	webURL    string
}

// humanVerificationFromResponse inspects a response for a Proton human
// verification challenge (HTTP 422 with error code 9001).
func humanVerificationFromResponse(response *http.Response, body []byte) (
	verification humanVerification, ok bool,
) {
	if response.StatusCode != http.StatusUnprocessableEntity {
		return humanVerification{}, false
	}

	var errorBody struct {
		Code    uint `json:"Code"`
		Details struct {
			HumanVerificationToken   string   `json:"HumanVerificationToken"`
			HumanVerificationMethods []string `json:"HumanVerificationMethods"`
			WebURL                   string   `json:"WebUrl"`
		} `json:"Details"`
	}
	err := json.Unmarshal(body, &errorBody)
	if err != nil {
		return humanVerification{}, false
	}

	const humanVerificationCode = 9001
	if errorBody.Code != humanVerificationCode || errorBody.Details.HumanVerificationToken == "" {
		return humanVerification{}, false
	}

	tokenType := "captcha"
	if len(errorBody.Details.HumanVerificationMethods) > 0 {
		tokenType = errorBody.Details.HumanVerificationMethods[0]
	}

	return humanVerification{
		token:     errorBody.Details.HumanVerificationToken,
		tokenType: tokenType,
		webURL:    errorBody.Details.WebURL,
	}, true
}

// setHeaders sets the minimal necessary headers for Proton API requests
// to succeed without being blocked by their "security" measures.
// See the appVersion constant in [newAPIClient] on how the application
// version must be set to a recent enough version or they block your
// request. "SeCuRiTy"...
func (c *apiClient) setHeaders(request *http.Request) {
	request.Header.Set("User-Agent", c.userAgent)
	request.Header.Set("x-pm-appversion", c.appVersion)
	request.Header.Set("x-pm-locale", "en_US")
}

// setAuthenticatedHeaders sets [c.setHeaders] headers plus the ones
// identifying the authenticated session: the session UID and the access
// token as a bearer token.
func (c *apiClient) setAuthenticatedHeaders(request *http.Request, s session) {
	c.setHeaders(request)
	request.Header.Set("x-pm-uid", s.uid)
	request.Header.Set("Authorization", "Bearer "+s.accessToken)
}

// authenticate performs the Proton VPN authentication flow to obtain an
// authenticated session, made of a UID and a VPN-scoped access token.
// If the account has TOTP two-factor authentication enabled, totpSecret must
// be the account's TOTP secret (base32 string or otpauth:// URL), or
// totpCode the temporary 6-digit code shown in the authenticator app. The
// TOTP secret takes precedence when both are set.
func (c *apiClient) authenticate(ctx context.Context, email, password, totpSecret, totpCode string,
) (s session, err error) {
	username, modulusPGPClearSigned, serverEphemeralBase64, saltBase64,
		srpSessionHex, version, err := c.authInfo(ctx, email)
	if err != nil {
		return session{}, fmt.Errorf("getting auth information: %w", err)
	}

	// Prepare SRP proof generator using Proton's official SRP parameters and hashing.
	srpAuth, err := srp.NewAuth(version, username, []byte(password),
		saltBase64, modulusPGPClearSigned, serverEphemeralBase64)
	if err != nil {
		return session{}, fmt.Errorf("initializing SRP auth: %w", err)
	}

	// Generate SRP proofs (A, M1) with the usual 2048-bit modulus.
	const modulusBits = 2048
	proofs, err := srpAuth.GenerateProofs(modulusBits)
	if err != nil {
		return session{}, fmt.Errorf("generating SRP proofs: %w", err)
	}

	return c.auth(ctx, email, srpSessionHex, totpSecret, totpCode, proofs)
}

// authInfo fetches SRP parameters for the account, needed to compute the
// SRP proofs sent to the authentication endpoint.
func (c *apiClient) authInfo(ctx context.Context, email string) (
	username, modulusPGPClearSigned, serverEphemeralBase64, saltBase64, srpSessionHex string,
	version int, err error,
) {
	requestBody := struct {
		Username string `json:"Username"`
	}{Username: email}

	response, err := c.request(ctx, func() (*http.Request, error) {
		buffer := bytes.NewBuffer(nil)
		encoder := json.NewEncoder(buffer)
		if err := encoder.Encode(requestBody); err != nil {
			return nil, fmt.Errorf("encoding request body: %w", err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURLBase+"/auth/info", buffer)
		if err != nil {
			return nil, fmt.Errorf("creating request: %w", err)
		}
		c.setHeaders(request)
		request.Header.Set("Content-Type", "application/json")
		return request, nil
	})
	if err != nil {
		return "", "", "", "", "", 0, err
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return "", "", "", "", "", 0, fmt.Errorf("reading response body: %w", err)
	} else if response.StatusCode != http.StatusOK {
		return "", "", "", "", "", 0, buildError(response.StatusCode, responseBody)
	}

	var info struct {
		Code            uint   `json:"Code"`              // 1000 on success
		Modulus         string `json:"Modulus"`           // PGP clearsigned modulus string
		ServerEphemeral string `json:"ServerEphemeral"`   // base64
		Version         *uint  `json:"Version,omitempty"` // 4 as of 2025-10-26
		Salt            string `json:"Salt"`              // base64
		SRPSession      string `json:"SRPSession"`        // hexadecimal
		Username        string `json:"Username"`          // user without @domain.com. Mine has its first letter capitalized.
	}
	err = json.Unmarshal(responseBody, &info)
	if err != nil {
		return "", "", "", "", "", 0, fmt.Errorf("decoding response body: %w", err)
	}

	const successCode = 1000
	switch {
	case info.Code != successCode:
		return "", "", "", "", "", 0, fmt.Errorf("response code %d is not expected success code %d",
			info.Code, successCode)
	case info.Modulus == "":
		return "", "", "", "", "", 0, errors.New("modulus is empty in response")
	case info.ServerEphemeral == "":
		return "", "", "", "", "", 0, errors.New("server ephemeral is empty in response")
	case info.Salt == "":
		return "", "", "", "", "", 0, errors.New("salt is empty in response")
	case info.SRPSession == "":
		return "", "", "", "", "", 0, errors.New("SRP session is empty in response")
	case info.Version == nil:
		return "", "", "", "", "", 0, errors.New("version is missing in response")
	// Accounts whose login is an external address (for example a Gmail one) have
	// no Proton username, so Proton returns an empty Username together with
	// perfectly valid SRP parameters. The username is only used to build the
	// password hash, and HashPassword ignores it for auth versions 3 and 4
	// (see github.com/ProtonMail/go-srp: versions 3 and 4 hash password+salt+modulus
	// only); the subsequent /core/v4/auth call sends the email, not this field.
	// Only the legacy versions 0 to 2 actually need it.
	case info.Username == "" && *info.Version < 3:
		return "", "", "", "", "", 0, errors.New("username is empty in response")
	}

	version = int(*info.Version) //nolint:gosec // the auth version is a small protocol number
	return info.Username, info.Modulus, info.ServerEphemeral, info.Salt,
		info.SRPSession, version, nil
}

// auth performs the SRP proof submission to obtain an authenticated session.
// If the account has two-factor authentication enabled, the TOTP code
// generated from totpSecret (or totpCode, the temporary 6-digit code, if no
// secret is set) is submitted to the two-factor authentication endpoint to
// complete the authentication.
func (c *apiClient) auth(ctx context.Context, email, srpSession, totpSecret, totpCode string,
	proofs *srp.Proofs,
) (s session, err error) {
	requestBody := struct {
		ClientEphemeral string `json:"ClientEphemeral"` // base64(A)
		ClientProof     string `json:"ClientProof"`     // base64(M1)
		SRPSession      string `json:"SRPSession"`      // hexadecimal
		Username        string `json:"Username"`        // user@protonmail.com
	}{
		ClientEphemeral: base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		ClientProof:     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		SRPSession:      srpSession,
		Username:        email,
	}

	response, err := c.request(ctx, func() (*http.Request, error) {
		buffer := bytes.NewBuffer(nil)
		encoder := json.NewEncoder(buffer)
		if err := encoder.Encode(requestBody); err != nil {
			return nil, fmt.Errorf("encoding request body: %w", err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURLBase+"/auth", buffer)
		if err != nil {
			return nil, fmt.Errorf("creating request: %w", err)
		}
		c.setHeaders(request)
		request.Header.Set("Content-Type", "application/json")
		return request, nil
	})
	if err != nil {
		return session{}, err
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return session{}, fmt.Errorf("reading response body: %w", err)
	} else if response.StatusCode != http.StatusOK {
		return session{}, buildError(response.StatusCode, responseBody)
	}

	// twoFAStatus is the bitmask of two-factor authentication methods enabled
	// on the account, as returned by Proton in the `TwoFactor` and `2FA.Enabled`
	// fields of the auth response.
	type twoFAStatus uint

	const (
		twoFADisabled twoFAStatus = iota // 0
		twoFAHasTOTP                     // 1, TOTP bit.
		twoFAHasFIDO2                    // 2, FIDO2 bit.
	)

	type twoFAInfo struct {
		Enabled twoFAStatus `json:"Enabled"`
		FIDO2   struct {
			AuthenticationOptions any   `json:"AuthenticationOptions"`
			RegisteredKeys        []any `json:"RegisteredKeys"`
		} `json:"FIDO2"`
		TOTP uint `json:"TOTP"`
	}

	var auth struct {
		Code        uint        `json:"Code"` // 1000 on success
		UID         string      `json:"UID"`  // 32-chars lowercase and digits
		AccessToken string      `json:"AccessToken"`
		Scopes      []string    `json:"Scopes"`      // should contain "vpn"
		ServerProof string      `json:"ServerProof"` // base64(M2)
		TwoFactor   twoFAStatus `json:"TwoFactor"`   // 0 if 2FA not required
		TwoFA       twoFAInfo   `json:"2FA"`
	}

	err = json.Unmarshal(responseBody, &auth)
	if err != nil {
		return session{}, fmt.Errorf("decoding response body: %w", err)
	}

	m2, err := base64.StdEncoding.DecodeString(auth.ServerProof)
	if err != nil {
		return session{}, fmt.Errorf("decoding server proof: %w", err)
	}
	if !bytes.Equal(m2, proofs.ExpectedServerProof) {
		return session{}, fmt.Errorf("server proof from server %x is not expected proof %x",
			m2, proofs.ExpectedServerProof)
	}

	const successCode = 1000
	switch {
	case auth.Code != successCode:
		return session{}, fmt.Errorf("response code %d is not expected success code %d",
			auth.Code, successCode)
	case auth.UID == "":
		return session{}, errors.New("UID is empty in auth response")
	case auth.AccessToken == "":
		return session{}, errors.New("access token is empty in auth response")
	}

	s = session{uid: auth.UID, accessToken: auth.AccessToken}

	// If two-factor authentication is required, submit the TOTP code to the
	// two-factor authentication endpoint to complete the authentication.
	//
	// The access token returned before two-factor authentication only carries
	// the partial session scopes (e.g. [self parent user twofactor]), and the
	// "vpn" scope is only granted once the two-factor code is accepted.
	twoFAMask := auth.TwoFactor | auth.TwoFA.Enabled
	if twoFAMask != twoFADisabled {
		switch {
		case twoFAMask&twoFAHasTOTP != 0:
			code, err := twoFactorCode(totpSecret, totpCode, time.Now())
			if err != nil {
				return session{}, err
			}
			return c.auth2FA(ctx, s, code)
		case twoFAMask&twoFAHasFIDO2 != 0:
			return session{}, errors.New("FIDO2 two-factor authentication is enabled on this account, " +
				"which is not supported, please enable TOTP two-factor authentication instead")
		default:
			return session{}, fmt.Errorf("unknown two-factor authentication method %d", twoFAMask)
		}
	}

	// Without 2FA, the response directly grants the full session, so check
	// that the account has the "vpn" scope.
	if !slices.Contains(auth.Scopes, "vpn") {
		return session{}, fmt.Errorf("VPN scope not found in scopes %v", auth.Scopes)
	}

	return s, nil
}

// auth2FA submits the TOTP code to complete two-factor authentication.
// Proton upgrades the access token scopes server-side, so the token is kept
// unless the response returns a new one.
func (c *apiClient) auth2FA(ctx context.Context, s session, totpCode string) (
	updatedSession session, err error,
) {
	requestBody := struct {
		TwoFactorCode string `json:"TwoFactorCode"`
	}{TwoFactorCode: totpCode}

	response, err := c.request(ctx, func() (*http.Request, error) {
		buffer := bytes.NewBuffer(nil)
		encoder := json.NewEncoder(buffer)
		if err := encoder.Encode(requestBody); err != nil {
			return nil, fmt.Errorf("encoding request body: %w", err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURLBase+"/auth/2fa", buffer)
		if err != nil {
			return nil, fmt.Errorf("creating request: %w", err)
		}
		c.setAuthenticatedHeaders(request, s)
		request.Header.Set("Content-Type", "application/json")
		return request, nil
	})
	if err != nil {
		return session{}, err
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return session{}, fmt.Errorf("reading response body: %w", err)
	} else if response.StatusCode != http.StatusOK {
		return session{}, buildError(response.StatusCode, responseBody)
	}

	var twoFA struct {
		Code        uint     `json:"Code"` // 1000 on success
		AccessToken string   `json:"AccessToken"`
		Scopes      []string `json:"Scopes"`
	}
	err = json.Unmarshal(responseBody, &twoFA)
	if err != nil {
		return session{}, fmt.Errorf("decoding response body: %w", err)
	}

	const successCode = 1000
	if twoFA.Code != successCode {
		return session{}, fmt.Errorf("response code %d is not expected success code %d: %s",
			twoFA.Code, successCode, responseBody)
	}
	if !slices.Contains(twoFA.Scopes, "vpn") {
		return session{}, fmt.Errorf("VPN scope not found in scopes %v after two-factor authentication",
			twoFA.Scopes)
	}

	updatedSession = s
	if twoFA.AccessToken != "" {
		updatedSession.accessToken = twoFA.AccessToken
	}
	return updatedSession, nil
}

// twoFactorCode returns the two-factor code to submit to Proton: the TOTP
// secret takes precedence and the code is generated from it, otherwise the
// user-provided temporary code is used as-is.
func twoFactorCode(totpSecret, totpCode string, now time.Time) (code string, err error) {
	switch {
	case totpSecret != "":
		code, err = generateTOTPCode(totpSecret, now)
		if err != nil {
			return "", fmt.Errorf("generating TOTP code: %w", err)
		}
		return code, nil
	case totpCode != "":
		return normalizeTOTPCode(totpCode)
	default:
		return "", errors.New("two-factor authentication is enabled on this account, " +
			"please set the TOTP secret or provide the 6-digit TOTP code")
	}
}

// generateTOTPCode returns the TOTP code for the given time, generated from
// the given secret, which can be either a base32 string or an otpauth:// URL.
func generateTOTPCode(secret string, now time.Time) (code string, err error) {
	normalizedSecret, err := normalizeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	if normalizedSecret == "" {
		return "", errors.New("the TOTP secret is empty, please provide the base32 secret or the " +
			"full otpauth:// URL shown when enabling two-factor authentication in Proton")
	}
	code, err = totp.GenerateCode(normalizedSecret, now)
	if err != nil {
		return "", fmt.Errorf("the TOTP secret is not a valid base32 string: %w", err)
	}
	return code, nil
}

// normalizeTOTPCode validates a user-provided temporary TOTP code: it must
// be the 6-digit code shown in the authenticator app. Whitespace is
// stripped from the code.
func normalizeTOTPCode(code string) (normalized string, err error) {
	code = strings.Join(strings.Fields(code), "")
	const codeLength = 6
	invalid := len(code) != codeLength
	for _, r := range code {
		if r < '0' || r > '9' {
			invalid = true
			break
		}
	}
	if invalid {
		return "", fmt.Errorf("the TOTP code must be the 6-digit temporary code shown in your "+
			"authenticator app, got %q", code)
	}
	return code, nil
}

// normalizeTOTPSecret extracts the base32 secret from an otpauth:// URL if
// needed, and removes formatting characters which are commonly present in
// copied secrets.
func normalizeTOTPSecret(secret string) (normalized string, err error) {
	secret = strings.TrimSpace(secret)
	if strings.HasPrefix(secret, "otpauth://") {
		key, err := otp.NewKeyFromURL(secret)
		if err != nil {
			return "", fmt.Errorf("parsing otpauth URL: %w", err)
		}
		secret = key.Secret()
	}
	// If the user copied just the "secret=..." query parameter, strip the
	// prefix. A base32 secret never contains "=", so this is unambiguous.
	if strings.HasPrefix(strings.ToLower(secret), "secret=") {
		secret = secret[len("secret="):]
	}

	// Keep only base32 alphabet characters (A-Z, 2-7), dropping any
	// formatting characters (spaces, newlines, hyphens, underscores,
	// base32 padding, and even invisible Unicode characters which can be
	// picked up when copying from a web page).
	var builder strings.Builder
	hasInvalidDigit := false
	for _, r := range secret {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7'):
			builder.WriteRune(r)
		case (r >= '0' && r <= '1') || (r >= '8' && r <= '9'):
			// Digits 0, 1, 8 and 9 are not part of the base32 alphabet.
			hasInvalidDigit = true
		}
	}

	if hasInvalidDigit {
		return "", errors.New("the TOTP secret contains the digits 0, 1, 8 or 9 which are not " +
			"part of the base32 alphabet, please check that you copied the secret " +
			"(and not a 6-digit TOTP code) correctly")
	}

	return builder.String(), nil
}

type apiData struct {
	LogicalServers []logicalServer `json:"LogicalServers"`
}

type logicalServer struct {
	Name        string           `json:"Name"`
	ExitCountry string           `json:"ExitCountry"`
	Region      *string          `json:"Region"`
	City        *string          `json:"City"`
	Servers     []physicalServer `json:"Servers"`
	Features    uint16           `json:"Features"`
	Tier        *uint8           `json:"Tier,omitempty"`
}

type physicalServer struct {
	EntryIP         netip.Addr `json:"EntryIP,omitempty"`   // IPv4 entry address, invalid if not set
	EntryIPv6       netip.Addr `json:"EntryIPv6,omitempty"` // IPv6 entry address, invalid if not set
	ExitIP          netip.Addr `json:"ExitIP"`
	Domain          string     `json:"Domain"`
	Status          uint8      `json:"Status"`
	X25519PublicKey string     `json:"X25519PublicKey"`
}

// fetchServers fetches the logical servers. The access token of the session
// must hold the "vpn" scope, which is only granted by the Proton VPN API
// gateway (see [apiClient.authenticate]).
func (c *apiClient) fetchServers(ctx context.Context, s session) (data apiData, err error) {
	response, err := c.request(ctx, func() (*http.Request, error) {
		request, err := http.NewRequestWithContext(ctx,
			http.MethodGet, c.apiURLBase+"/vpn/v1/logicals?WithIpV6=1", nil)
		if err != nil {
			return nil, err
		}
		c.setAuthenticatedHeaders(request, s)
		return request, nil
	})
	if err != nil {
		return data, err
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return data, fmt.Errorf("reading response body: %w", err)
	} else if response.StatusCode != http.StatusOK {
		return data, buildError(response.StatusCode, responseBody)
	}

	if err := json.Unmarshal(responseBody, &data); err != nil {
		return data, fmt.Errorf("decoding response body: %w", err)
	}

	return data, nil
}

// apiError is a Proton API error: a response with a non-200 status code and
// the response body, so the Proton error code can be extracted.
type apiError struct {
	httpCode int
	body     []byte
}

func (e *apiError) Error() string {
	prettyCode := http.StatusText(e.httpCode)
	var protonError struct {
		Code    *int              `json:"Code,omitempty"`
		Error   *string           `json:"Error,omitempty"`
		Details map[string]string `json:"Details"`
	}
	decoder := json.NewDecoder(bytes.NewReader(e.body))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&protonError)
	if err != nil || protonError.Error == nil || protonError.Code == nil {
		return fmt.Sprintf("HTTP status code not OK: %s: %s", prettyCode, e.body)
	}

	details := make([]string, 0, len(protonError.Details))
	for key, value := range protonError.Details {
		details = append(details, fmt.Sprintf("%s: %s", key, value))
	}

	return fmt.Sprintf("HTTP status code not OK: %s: %s (code %d with details: %s)",
		prettyCode, *protonError.Error, *protonError.Code, strings.Join(details, ", "))
}

func buildError(httpCode int, body []byte) error {
	return &apiError{httpCode: httpCode, body: body}
}
