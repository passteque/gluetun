package privateinternetaccess

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/qdm12/gluetun/internal/format"
	"github.com/qdm12/gluetun/internal/provider/utils"
)

var ErrServerNameNotFound = errors.New("server name not found in servers")

// PortForward obtains a VPN server side port forwarded from PIA.
func (p *Provider) PortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (ports []uint16, err error) {
	switch {
	case !objects.Gateway.IsValid():
		panic("gateway is not set")
	case objects.Username == "":
		panic("username is not set")
	case objects.Password == "":
		panic("password is not set")
	}

	err = p.setServerDetailsAsNeeded(&objects)
	if err != nil {
		return nil, fmt.Errorf("setting server details: %w", err)
	}
	// Cached for [Provider.KeepPortForward], which can only be called after this method.
	p.serverName = objects.ServerName
	p.hostname = objects.Hostname

	serverName := objects.ServerName
	hostname := objects.Hostname
	logger := objects.Logger

	if hostname == "" {
		logger.Warn("port forwarding might not work since Private Internet Access now verifies " +
			"TLS certificates using hostnames instead of server names, and no hostname is known " +
			"for server " + serverName + ": update the servers data or set SERVER_HOSTNAMES")
	}

	if !objects.CanPortForward {
		return nil, fmt.Errorf("%w: for server %s", ErrServerNameNotFound, serverName)
	}

	privateIPClient, err := newHTTPClient(serverName, hostname, objects.Client)
	if err != nil {
		return nil, fmt.Errorf("creating custom HTTP client: %w", err)
	}

	data, err := readPIAPortForwardData(p.portForwardPath)
	if err != nil {
		return nil, fmt.Errorf("reading saved port forwarded data: %w", err)
	}

	dataFound := data.Port > 0
	durationToExpiration := data.Expiration.Sub(p.timeNow())
	expired := durationToExpiration <= 0

	if dataFound {
		logger.Info("Found saved forwarded port data for port " + strconv.Itoa(int(data.Port)))
		if expired {
			logger.Warn("Forwarded port data expired on " +
				data.Expiration.Format(time.RFC1123) + ", getting another one")
		}
	}

	p.apiIP, err = findAPIIP(ctx, privateIPClient, objects.Gateway)
	if err != nil {
		return nil, fmt.Errorf("finding API IP address: %w", err)
	}

	if !dataFound || expired {
		client := objects.Client
		data, err = refreshPIAPortForwardData(ctx, client, privateIPClient, p.apiIP,
			p.portForwardPath, objects.Username, objects.Password)
		if err != nil {
			return nil, fmt.Errorf("refreshing port forward data: %w", err)
		}
		durationToExpiration = data.Expiration.Sub(p.timeNow())
	}

	// First time binding
	err = bindWithRefresh(ctx, logger,
		func() error {
			return bindPort(ctx, privateIPClient, p.apiIP, data)
		},
		func() error {
			var refreshErr error
			data, refreshErr = refreshPIAPortForwardData(ctx, objects.Client, privateIPClient, p.apiIP,
				p.portForwardPath, objects.Username, objects.Password)
			if refreshErr != nil {
				return refreshErr
			}
			durationToExpiration = data.Expiration.Sub(p.timeNow())
			return nil
		})
	if err != nil {
		return nil, err
	}

	logger.Info("Port forwarded data expires in " + format.FriendlyDuration(durationToExpiration))

	return []uint16{data.Port}, nil
}

var ErrPortForwardedExpired = errors.New("port forwarded data expired")

func (p *Provider) KeepPortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (err error) {
	if !objects.Gateway.IsValid() {
		panic("gateway is not set")
	}

	privateIPClient, err := newHTTPClient(p.serverName, p.hostname, objects.Client)
	if err != nil {
		return fmt.Errorf("creating custom HTTP client: %w", err)
	}

	data, err := readPIAPortForwardData(p.portForwardPath)
	if err != nil {
		return fmt.Errorf("reading saved port forwarded data: %w", err)
	}

	durationToExpiration := data.Expiration.Sub(p.timeNow())
	expiryTimer := time.NewTimer(durationToExpiration)
	const keepAlivePeriod = 15 * time.Minute
	// Timer behaving as a ticker
	keepAliveTimer := time.NewTimer(keepAlivePeriod)

	for {
		select {
		case <-ctx.Done():
			if !keepAliveTimer.Stop() {
				<-keepAliveTimer.C
			}
			if !expiryTimer.Stop() {
				<-expiryTimer.C
			}
			return ctx.Err()
		case <-keepAliveTimer.C:
			err = bindPort(ctx, privateIPClient, p.apiIP, data)
			if err != nil {
				return fmt.Errorf("binding port: %w", err)
			}
			keepAliveTimer.Reset(keepAlivePeriod)
		case <-expiryTimer.C:
			return fmt.Errorf("%w: on %s", ErrPortForwardedExpired,
				data.Expiration.Format(time.RFC1123))
		}
	}
}

var errAPIIPNotFound = errors.New("API IP address not found")

func findAPIIP(ctx context.Context, client *http.Client, gateway netip.Addr) (
	apiIP netip.Addr, err error,
) {
	if gateway.Is6() {
		panic("IPv6 gateway not supported")
	}

	gatewayBytes := gateway.As4()
	gatewayBytes[3] = 1 // x.y.z.1

	gatewayBytes[2] = 128 // x.y.128.1
	oldAPIIP := netip.AddrFrom4(gatewayBytes)
	gatewayBytes[2] = 0 // x.y.0.1 - new API IP reported by some users
	newAPIIP := netip.AddrFrom4(gatewayBytes)
	possibleIPs := []netip.Addr{gateway, oldAPIIP, newAPIIP}

	errs := make([]error, 0, len(possibleIPs))
	for _, ip := range possibleIPs {
		const timeout = 5 * time.Second
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		url := url.URL{
			Scheme: "https",
			Host:   net.JoinHostPort(ip.String(), "19999"),
			Path:   "/ping",
		}

		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url.String(), nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("trying IP %s: %w", ip, err))
			continue
		}

		response, err := client.Do(request)
		if err != nil {
			errs = append(errs, fmt.Errorf("trying IP %s: %w", ip, err))
			continue
		}

		_ = response.Body.Close()
		return ip, nil
	}

	return netip.Addr{}, fmt.Errorf("%w: %w", errAPIIPNotFound, errors.Join(errs...))
}

func refreshPIAPortForwardData(ctx context.Context, client, privateIPClient *http.Client,
	apiIP netip.Addr, portForwardPath, username, password string,
) (data piaPortForwardData, err error) {
	data.Token, err = fetchToken(ctx, client, username, password)
	if err != nil {
		return data, fmt.Errorf("fetching token: %w", err)
	}

	data.Port, data.Signature, data.Expiration, err = fetchPortForwardData(ctx, privateIPClient, apiIP, data.Token)
	if err != nil {
		return data, fmt.Errorf("fetching port forwarding data: %w", err)
	}

	if err := writePIAPortForwardData(portForwardPath, data); err != nil {
		return data, fmt.Errorf("persisting port forwarding data: %w", err)
	}

	return data, nil
}

type piaPayload struct {
	Token      string    `json:"token"`
	Port       uint16    `json:"port"`
	Expiration time.Time `json:"expires_at"`
}

type piaPortForwardData struct {
	Port       uint16    `json:"port"`
	Token      string    `json:"token"`
	Signature  string    `json:"signature"`
	Expiration time.Time `json:"expires_at"`
}

func readPIAPortForwardData(portForwardPath string) (data piaPortForwardData, err error) {
	file, err := os.Open(portForwardPath)
	if os.IsNotExist(err) {
		return data, nil
	} else if err != nil {
		return data, err
	}

	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&data); err != nil {
		_ = file.Close()
		return data, err
	}

	return data, file.Close()
}

func writePIAPortForwardData(portForwardPath string, data piaPortForwardData) (err error) {
	const permission = fs.FileMode(0o644)
	file, err := os.OpenFile(portForwardPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, permission)
	if err != nil {
		return err
	}

	encoder := json.NewEncoder(file)

	if err := encoder.Encode(data); err != nil {
		_ = file.Close()
		return err
	}

	return file.Close()
}

func unpackPayload(payload string) (port uint16, token string, expiration time.Time, err error) {
	b, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return 0, "", expiration,
			fmt.Errorf("%w: for payload: %s", err, payload)
	}

	var payloadData piaPayload
	if err := json.Unmarshal(b, &payloadData); err != nil {
		return 0, "", expiration,
			fmt.Errorf("%w: for data: %s", err, string(b))
	}

	return payloadData.Port, payloadData.Token, payloadData.Expiration, nil
}

func packPayload(port uint16, token string, expiration time.Time) (payload string, err error) {
	// PIA signs the exact payload bytes it returns from the signature API.
	// Its timestamps always carry 9 fractional digits, whereas time.Time's
	// JSON marshaler uses RFC3339Nano and drops trailing zeros, which changes
	// the bytes and invalidates the signature. Format the expiration explicitly
	// to keep the payload byte-identical, including for saved data written by
	// older versions with dropped trailing zeros.
	const expirationFormat = "2006-01-02T15:04:05.000000000Z07:00"
	payloadData := struct {
		Token      string `json:"token"`
		Port       uint16 `json:"port"`
		Expiration string `json:"expires_at"`
	}{
		Token:      token,
		Port:       port,
		Expiration: expiration.Format(expirationFormat),
	}

	b, err := json.Marshal(&payloadData)
	if err != nil {
		return "", err
	}

	payload = base64.StdEncoding.EncodeToString(b)
	return payload, nil
}

var errEmptyToken = errors.New("token received is empty")

// bindWithRefresh binds the forwarded port, refreshing the port forwarding
// data between attempts when PIA rejects it. A 401 or 403 bind failure means
// the token or signature the bind used was rejected, so the data is refreshed
// and the bind retried. Any other bind failure (busy-port errors aside) is
// returned to the caller unchanged, leaving the retry with the same data to
// the caller.
//
// The retry policy: retries are immediate (no delay), at most 3 consecutive
// rejected-data bind failures are tolerated before giving up and returning
// the last bind error, and the count resets on a successful bind. Busy-port
// failures keep their existing behavior (refresh and retry until a free port
// is found) and do not count toward the limit, since every refresh allocates
// another port.
func bindWithRefresh(ctx context.Context, logger utils.Logger,
	bind, refresh func() error,
) error {
	const maxBindFailures = 3
	bindFailures := 0
	for ctx.Err() == nil {
		err := bind()
		switch {
		case err == nil:
			return nil
		case errors.Is(err, errPortBusy):
		default:
			var statusErr *statusError
			if !errors.As(err, &statusErr) ||
				(statusErr.code != http.StatusUnauthorized && statusErr.code != http.StatusForbidden) {
				return fmt.Errorf("binding port: %w", err)
			}
			bindFailures++
			if bindFailures >= maxBindFailures {
				return fmt.Errorf("binding port: %w", err)
			}
		}
		logger.Warn("refreshing port forward data and trying again because " + err.Error())
		refreshErr := refresh()
		if refreshErr != nil {
			return fmt.Errorf("refreshing port forward data: %w", refreshErr)
		}
	}
	return ctx.Err()
}

func fetchToken(ctx context.Context, client *http.Client,
	username, password string,
) (token string, err error) {
	errSubstitutions := map[string]string{
		url.QueryEscape(username): "<username>",
		url.QueryEscape(password): "<password>",
	}

	// Define a timeout since the default client has a large timeout and we don't
	// want to wait too long.
	const timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	form := url.Values{}
	form.Add("username", username)
	form.Add("password", password)
	url := url.URL{
		Scheme: "https",
		Host:   "www.privateinternetaccess.com",
		Path:   "/api/client/v2/token",
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", replaceInErr(err, errSubstitutions)
	}

	request.Header.Add("Content-Type", "application/x-www-form-urlencoded")

	response, err := client.Do(request)
	if err != nil {
		return "", replaceInErr(err, errSubstitutions)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return "", makeNOKStatusError(response, errSubstitutions)
	}

	decoder := json.NewDecoder(response.Body)
	var result struct {
		Token string `json:"token"`
	}
	if err := decoder.Decode(&result); err != nil {
		return "", fmt.Errorf("decoding response: %w", err)
	}

	if result.Token == "" {
		return "", errEmptyToken
	}
	return result.Token, nil
}

func fetchPortForwardData(ctx context.Context, client *http.Client, apiIP netip.Addr, token string) (
	port uint16, signature string, expiration time.Time, err error,
) {
	errSubstitutions := map[string]string{url.QueryEscape(token): "<token>"}

	// Define a timeout since the default client has a large timeout and we don't
	// want to wait too long.
	const timeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	queryParams := make(url.Values)
	queryParams.Add("token", token)
	url := url.URL{
		Scheme:   "https",
		Host:     net.JoinHostPort(apiIP.String(), "19999"),
		Path:     "/getSignature",
		RawQuery: queryParams.Encode(),
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url.String(), nil)
	if err != nil {
		err = replaceInErr(err, errSubstitutions)
		return 0, "", expiration, fmt.Errorf("obtaining signature payload: %w", err)
	}

	response, err := client.Do(request)
	if err != nil {
		err = replaceInErr(err, errSubstitutions)
		return 0, "", expiration, fmt.Errorf("obtaining signature payload: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return 0, "", expiration, makeNOKStatusError(response, errSubstitutions)
	}

	decoder := json.NewDecoder(response.Body)
	var data struct {
		Status    string `json:"status"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := decoder.Decode(&data); err != nil {
		return 0, "", expiration, fmt.Errorf("decoding response: %w", err)
	}

	if data.Status != "OK" {
		return 0, "", expiration, fmt.Errorf("%w: status is: %s", ErrBadResponse, data.Status)
	}

	port, _, expiration, err = unpackPayload(data.Payload)
	if err != nil {
		return 0, "", expiration, fmt.Errorf("unpacking payload data: %w", err)
	}
	return port, data.Signature, expiration, err
}

var (
	ErrBadResponse = errors.New("bad response received")
	errPortBusy    = errors.New("port is busy")
)

var (
	regexPortBusy = regexp.MustCompile(`(?i)^port \d+ is busy\. `)
	regexNumber   = regexp.MustCompile(`\d+`)
)

func bindPort(ctx context.Context, client *http.Client, apiIPAddress netip.Addr, data piaPortForwardData) (err error) {
	// Define a timeout since the default client has a large timeout and we don't
	// want to wait too long.
	const timeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload, err := packPayload(data.Port, data.Token, data.Expiration)
	if err != nil {
		return fmt.Errorf("serializing payload: %w", err)
	}

	queryParams := make(url.Values)
	queryParams.Add("payload", payload)
	queryParams.Add("signature", data.Signature)
	bindPortURL := url.URL{
		Scheme:   "https",
		Host:     net.JoinHostPort(apiIPAddress.String(), "19999"),
		Path:     "/bindPort",
		RawQuery: queryParams.Encode(),
	}

	errSubstitutions := map[string]string{
		url.QueryEscape(payload):        "<payload>",
		url.QueryEscape(data.Signature): "<signature>",
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, bindPortURL.String(), nil)
	if err != nil {
		return replaceInErr(err, errSubstitutions)
	}

	response, err := client.Do(request)
	if err != nil {
		return replaceInErr(err, errSubstitutions)
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK, http.StatusConflict:
	default:
		return makeNOKStatusError(response, errSubstitutions)
	}

	decoder := json.NewDecoder(response.Body)
	var responseData struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := decoder.Decode(&responseData); err != nil {
		return fmt.Errorf("decoding response: from %s: %w", bindPortURL.String(), err)
	}

	switch response.StatusCode {
	case http.StatusOK:
		if responseData.Status != "OK" {
			return fmt.Errorf("%w: status %q and message %q", ErrBadResponse, responseData.Status, responseData.Message)
		}
		return nil
	case http.StatusConflict:
		portIsBusy := regexPortBusy.FindString(responseData.Message)
		if portIsBusy == "" {
			return fmt.Errorf("%w response received with unexpected message %q not matching regex %q",
				errPortBusy, responseData.Message, regexPortBusy.String())
		}
		portStr := regexNumber.FindString(portIsBusy)
		rest := strings.TrimPrefix(responseData.Message, portIsBusy)
		return fmt.Errorf("%w: %s - %s", errPortBusy, portStr, rest)
	default:
		panic("unreachable code")
	}
}

// replaceInErr is used to remove sensitive information from errors.
func replaceInErr(err error, substitutions map[string]string) error {
	s := replaceInString(err.Error(), substitutions)
	return errors.New(s)
}

// replaceInString is used to remove sensitive information.
func replaceInString(s string, substitutions map[string]string) string {
	for old, new := range substitutions {
		s = strings.ReplaceAll(s, old, new)
	}
	return s
}

// statusError is a non-OK HTTP status from the PIA port forwarding API. It
// carries the status code so callers can distinguish a data rejection (401 or
// 403) from a transient failure.
type statusError struct {
	url    string
	code   int
	status string
	body   string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("HTTP status code not OK: %s: %d %s: response received: %s",
		e.url, e.code, e.status, e.body)
}

func makeNOKStatusError(response *http.Response, substitutions map[string]string) (err error) {
	url := response.Request.URL.String()
	url = replaceInString(url, substitutions)

	b, _ := io.ReadAll(response.Body)

	var responseData struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(b, &responseData); err == nil {
		responseData.Message = replaceInString(responseData.Message, substitutions)
		return &statusError{
			url:    url,
			code:   response.StatusCode,
			status: response.Status,
			body:   fmt.Sprintf("status %q and message %q", responseData.Status, responseData.Message),
		}
	}

	// Fallback on non JSON response body
	shortenMessage := string(b)
	shortenMessage = strings.ReplaceAll(shortenMessage, "\n", "")
	shortenMessage = strings.ReplaceAll(shortenMessage, "  ", " ")
	shortenMessage = replaceInString(shortenMessage, substitutions)

	return &statusError{
		url:    url,
		code:   response.StatusCode,
		status: response.Status,
		body:   shortenMessage,
	}
}
