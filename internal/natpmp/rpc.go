package natpmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"
)

// noInternalPort is passed to rpc when the response has no internal port to
// match, for example the response to an external address request, which does
// not carry any port.
const noInternalPort = uint16(0)

// connectionFailedError is returned by [Client.rpc] when no attempt got an
// answer from the gateway. It wraps the network error of the last attempt,
// such as [syscall.ECONNREFUSED] or [os.ErrDeadlineExceeded], so that callers
// can tell them apart.
type connectionFailedError struct {
	failedAttempts string
	lastAttemptErr error
}

func (e *connectionFailedError) Error() string {
	return "connection failed: failed attempts: " + e.failedAttempts
}

func (e *connectionFailedError) Unwrap() error {
	return e.lastAttemptErr
}

// rpc sends the request to the gateway over the UDP connection of the client,
// and returns the response to the request. The exchange is retried until an
// answer is found, with the connection duration doubling on every network
// error, see https://www.ietf.org/rfc/rfc6886.html#section-3.1
// The expectedInternalPort is the internal port the response has to echo, or
// noInternalPort. See checkResponse.
func (c *Client) rpc(ctx context.Context, gateway netip.Addr, request []byte,
	expectedResponseSize uint, expectedInternalPort uint16,
) (response []byte, err error) {
	if gateway.IsUnspecified() || !gateway.IsValid() {
		return nil, errors.New("gateway IP is unspecified")
	}

	err = checkRequest(request)
	if err != nil {
		return nil, fmt.Errorf("checking request: %w", err)
	}

	// Requests are serialized and share a single UDP connection to the gateway,
	// see the Client documentation.
	c.mutex.Lock()
	defer c.mutex.Unlock()

	gatewayIP := gateway.AsSlice()

	// Opcodes between 0 and 127 are client requests.  Opcodes from 128 to
	// 255 are corresponding server responses.
	const operationCodeMask = 128
	expectedOperationCode := request[1] | operationCodeMask

	const maxResponseSize = 16
	buffer := make([]byte, maxResponseSize)

	// Connection duration doubles on every network error
	// Note it does not double if a response packet is discarded, for example
	// because it comes from another source IP address than the gateway.
	connectionDuration := c.initialConnectionDuration

	var retryCount uint
	var failedAttempts []string
	var lastAttemptErr error
	for retryCount = 0; retryCount < c.maxRetries; retryCount++ { //nolint:intrange
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("sending request: %w", ctx.Err())
		default:
		}

		// The connection is dropped after a write error, so it is obtained
		// again at every attempt.
		connection, err := c.connectionFor(ctx, gateway)
		if err != nil {
			return nil, err
		}

		deadline := time.Now().Add(connectionDuration)
		err = connection.SetDeadline(deadline)
		if err != nil {
			return nil, fmt.Errorf("setting connection deadline: %w", err)
		}

		// A canceled context has to interrupt the pending read without closing
		// the UDP connection, shared with the other requests of the client: the
		// read deadline is moved to the past, and it is set again at the next
		// attempt.
		stopOnContextDone := context.AfterFunc(ctx, func() {
			_ = connection.SetReadDeadline(time.Now())
		})

		var attemptErr error
		var failedAttempt string
		_, writeErr := connection.Write(request)
		if writeErr != nil {
			attemptErr = fmt.Errorf("writing to connection: %w", writeErr)
			failedAttempt = attemptErr.Error()
			// A connected UDP connection reports, at its next write, the ICMP
			// error received for a previous write. The error is sticky to the
			// connection, so a new one is dialed for the next attempt.
			if closeErr := c.closeConnection(); closeErr != nil {
				stopOnContextDone()
				return nil, fmt.Errorf("closing connection after write error: %w", closeErr)
			}
		} else {
			exchangedResponse, discardedMessages, readErr := readResponse(connection,
				gatewayIP, expectedOperationCode, expectedResponseSize,
				expectedInternalPort, buffer)
			attemptErr = readErr
			if readErr == nil {
				response = exchangedResponse
			} else {
				failedAttempt = strings.Join(
					append(discardedMessages, readErr.Error()), "; ")
			}
		}
		stopOnContextDone()

		if attemptErr == nil {
			break
		}

		if fatalErr := handleNetworkError(ctx, connectionDuration,
			c.maxRetries, retryCount, attemptErr); fatalErr != nil {
			return nil, fmt.Errorf("exchanging with gateway: %w", fatalErr)
		}
		connectionDuration *= 2
		failedAttempts = append(failedAttempts, failedAttempt)
		lastAttemptErr = attemptErr
	}

	if retryCount == c.maxRetries {
		return nil, &connectionFailedError{
			failedAttempts: dedupFailedAttempts(failedAttempts),
			lastAttemptErr: lastAttemptErr,
		}
	}

	err = checkResponseResultCode(response)
	if err != nil {
		return nil, fmt.Errorf("checking response: %w", err)
	}

	return response, nil
}

// readResponse reads response packets from the connection until its deadline is
// reached, and returns the first packet which can be the response to the
// request. Any other packet is silently discarded: RFC 6886 requires it for a
// packet not coming from the gateway address, and it also has to be done for
// the packet of another exchange. Indeed a slow gateway answers every
// retransmission of a request, and all the requests share the same UDP
// connection, so a late duplicate answer to a previous request reaches the
// current request. For example a UDP port mapping response (opcode 0x81)
// received while expecting a TCP port mapping response (opcode 0x82), or the
// response to the mapping of another internal port. The reason of each
// discarded packet is returned, to be reported in the error message when no
// response is found. The returned error is the read error, usually a timeout
// when the deadline is reached without any matching packet.
func readResponse(connection *net.UDPConn, gatewayIP net.IP,
	expectedOperationCode byte, expectedResponseSize uint,
	expectedInternalPort uint16, buffer []byte,
) (response []byte, discardedMessages []string, err error) {
	for {
		bytesRead, receivedRemoteAddress, err := connection.ReadFromUDP(buffer)
		if err != nil {
			return nil, discardedMessages, err
		}

		if !receivedRemoteAddress.IP.Equal(gatewayIP) {
			// Upon receiving a response packet, the client MUST check the source IP
			// address, and silently discard the packet if the address is not the
			// address of the gateway to which the request was sent.
			// See https://www.ietf.org/rfc/rfc6886.html#section-3.2
			discardedMessages = append(discardedMessages,
				fmt.Sprintf("received response from %s instead of gateway IP %s",
					receivedRemoteAddress.IP, gatewayIP))
			continue
		}

		response = buffer[:bytesRead]
		err = checkResponse(response, expectedOperationCode,
			expectedResponseSize, expectedInternalPort)
		if err != nil {
			discardedMessages = append(discardedMessages, err.Error())
			continue
		}

		return response, discardedMessages, nil
	}
}

// handleNetworkError returns the error to return when the network error of an
// attempt is not retryable, waiting for the retry pacing when needed. A
// network error is retryable when it is a timeout, meaning the gateway did not
// respond, or a connection refused error, which is the OS translation of an
// ICMP port unreachable message, meaning nothing was listening on the gateway
// port at that instant. A timed out read already waited for the connection
// duration to elapse, so only a refused exchange requires an explicit wait, to
// keep the same retry pace.
func handleNetworkError(ctx context.Context, connectionDuration time.Duration,
	maxRetries, retryCount uint, networkErr error,
) (err error) {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var netErr net.Error
	isTimeout := errors.As(networkErr, &netErr) && netErr.Timeout()
	isConnectionRefused := errors.Is(networkErr, syscall.ECONNREFUSED)
	if !isTimeout && !isConnectionRefused {
		return networkErr
	}
	if !isTimeout && retryCount+1 < maxRetries {
		timer := time.NewTimer(connectionDuration)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func dedupFailedAttempts(failedAttempts []string) (errorMessage string) {
	type data struct {
		message string
		indices []int
	}
	messageToData := make(map[string]data, len(failedAttempts))
	for i, message := range failedAttempts {
		metadata, ok := messageToData[message]
		if !ok {
			metadata.message = message
		}
		metadata.indices = append(metadata.indices, i)
		sort.Slice(metadata.indices, func(i, j int) bool {
			return metadata.indices[i] < metadata.indices[j]
		})
		messageToData[message] = metadata
	}

	// Sort by first index
	dataSlice := make([]data, 0, len(messageToData))
	for _, metadata := range messageToData {
		dataSlice = append(dataSlice, metadata)
	}
	sort.Slice(dataSlice, func(i, j int) bool {
		return dataSlice[i].indices[0] < dataSlice[j].indices[0]
	})

	dedupedFailedAttempts := make([]string, 0, len(dataSlice))
	for _, data := range dataSlice {
		newMessage := fmt.Sprintf("%s (%s)", data.message,
			indicesToTryString(data.indices))
		dedupedFailedAttempts = append(dedupedFailedAttempts, newMessage)
	}
	return strings.Join(dedupedFailedAttempts, "; ")
}

func indicesToTryString(indices []int) string {
	if len(indices) == 1 {
		return fmt.Sprintf("try %d", indices[0]+1)
	}
	tries := make([]string, len(indices))
	for i, index := range indices {
		tries[i] = fmt.Sprintf("%d", index+1)
	}
	return fmt.Sprintf("tries %s", strings.Join(tries, ", "))
}
