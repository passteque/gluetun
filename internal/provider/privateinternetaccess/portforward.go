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

// PortForward obtains a VPN server side port forwarded from PIA.
func (p *Provider) PortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (internalToExternalPorts map[uint16]uint16, err error) {
	switch {
	case objects.ServerName == "":
		return nil, errors.New("server name cannot be empty")
	case !objects.Gateway.IsValid():
		return nil, errors.New("gateway is not set")
	case objects.Username == "":
		return nil, errors.New("username is not set")
	case objects.Password == "":
		return nil, errors.New("password is not set")
	}

	serverName := objects.ServerName
	logger := objects.Logger

	if !objects.CanPortForward {
		return nil, fmt.Errorf("server name %s not found in servers", serverName)
	}

	privateIPClient, err := newHTTPClient(serverName)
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
			return bindPortRetryRequest(ctx, logger, firstBindRetryDelays, func(ctx context.Context) error {
				return bindPort(ctx, privateIPClient, p.apiIP, data)
			})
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

	return map[uint16]uint16{data.Port: data.Port}, nil
}

func (p *Provider) KeepPortForward(ctx context.Context,
	objects utils.PortForwardObjects,
) (err error) {
	switch {
	case objects.ServerName == "":
		return errors.New("server name cannot be empty")
	case !objects.Gateway.IsValid():
		return errors.New("gateway is not set")
	}

	privateIPClient, err := newHTTPClient(objects.ServerName)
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
			return fmt.Errorf("port forwarded data expired on %s",
				data.Expiration.Format(time.RFC1123))
		}
	}
}

func findAPIIP(ctx context.Context, client *http.Client, gateway netip.Addr) (
	apiIP netip.Addr, err error,
) {
	err = validateRegistrationIPv4(gateway, "gateway")
	if err != nil {
		return netip.Addr{}, err
	}

	gatewayBytes := gateway.As4()
	gatewayBytes[3] = 1 // x.y.z.1

	gatewayBytes[2] = 128 // x.y.128.1
	oldAPIIP := netip.AddrFrom4(gatewayBytes)
	gatewayBytes[2] = 0 // x.y.0.1 - new API IP reported by some users
	newAPIIP := netip.AddrFrom4(gatewayBytes)
	possibleIPs := []netip.Addr{gateway}
	if oldAPIIP != gateway {
		possibleIPs = append(possibleIPs, oldAPIIP)
	}
	if newAPIIP != gateway && newAPIIP != oldAPIIP {
		possibleIPs = append(possibleIPs, newAPIIP)
	}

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

	return netip.Addr{}, fmt.Errorf("API IP address not found: %w", errors.Join(errs...))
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
	const permission = fs.FileMode(0o600)
	err = file.Chmod(permission)
	if err != nil {
		_ = file.Close()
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
	const permission = fs.FileMode(0o600)
	file, err := os.OpenFile(portForwardPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, permission)
	if err != nil {
		return err
	}
	err = file.Chmod(permission)
	if err != nil {
		_ = file.Close()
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
	payloadData := piaPayload{
		Token:      token,
		Port:       port,
		Expiration: expiration,
	}

	b, err := json.Marshal(&payloadData)
	if err != nil {
		return "", err
	}

	payload = base64.StdEncoding.EncodeToString(b)
	return payload, nil
}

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
	tokenURL := url.URL{
		Scheme: "https",
		Host:   "www.privateinternetaccess.com",
		Path:   "/api/client/v2/token",
	}
	return fetchTokenFromURL(ctx, client, tokenURL.String(), username, password)
}

func fetchTokenFromURL(ctx context.Context, client *http.Client,
	tokenURL, username, password string,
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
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
		return "", errors.New("token received is empty")
	}
	return result.Token, nil
}

func fetchPortForwardData(ctx context.Context, client *http.Client, apiIP netip.Addr, token string) (
	port uint16, signature string, expiration time.Time, err error,
) {
	errSubstitutions := map[string]string{url.QueryEscape(token): tokenPlaceholder}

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
		return 0, "", expiration, fmt.Errorf("bad response received with status %s", data.Status)
	}

	port, _, expiration, err = unpackPayload(data.Payload)
	if err != nil {
		return 0, "", expiration, fmt.Errorf("unpacking payload data: %w", err)
	}
	return port, data.Signature, expiration, err
}

var (
	errPortBusy        = errors.New("port is busy")
	errBindPortRequest = errors.New("bind port request failed")
)

// firstBindRetryDelays are the delays between attempts when the first
// bind port request fails to complete, for example because the tunnel
// is still settling right after it came up.
var firstBindRetryDelays = []time.Duration{2 * time.Second, 4 * time.Second} //nolint:gochecknoglobals

// bindPortRetryRequest calls bind, and calls it again after each of the
// given delays if it fails with errBindPortRequest. Other errors are
// returned immediately.
func bindPortRetryRequest(ctx context.Context, logger utils.Logger,
	retryDelays []time.Duration, bind func(ctx context.Context) error,
) (err error) {
	for _, delay := range retryDelays {
		err = bind(ctx)
		if !errors.Is(err, errBindPortRequest) {
			return err
		}
		logger.Warn(err.Error() + " - retrying in " + delay.String())
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
	return bind(ctx)
}

var (
	regexPortBusy = regexp.MustCompile(`^port \d+ is busy\. `)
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
		return fmt.Errorf("%w: %w", errBindPortRequest, replaceInErr(err, errSubstitutions))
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
			return fmt.Errorf("bad response received with status %q and message %q", responseData.Status, responseData.Message)
		}
		return nil
	case http.StatusConflict:
		portIsBusy := regexPortBusy.FindString(responseData.Message)
		if portIsBusy == "" {
			return fmt.Errorf("port busy response received with unexpected message %q not matching regex %q",
				responseData.Message, regexPortBusy.String())
		}
		portStr := regexNumber.FindString(portIsBusy)
		rest := strings.TrimPrefix(responseData.Message, portIsBusy)
		return fmt.Errorf("%w: %s - %s", errPortBusy, portStr, rest)
	default:
		panic("unreachable code")
	}
}

// tokenPlaceholder replaces the token in errors returned.
const tokenPlaceholder = "<token>"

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
