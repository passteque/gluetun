package natpmp

import (
	"context"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func Test_Client_rpc(t *testing.T) {
	t.Parallel()

	// TCP port mapping request, for internal port 123, external port 456,
	// and a lifetime of 1200 seconds.
	tcpRequest := []byte{0x0, 0x2, 0x0, 0x0, 0x0, 0x7b, 0x1, 0xc8, 0x0, 0x0, 0x4, 0xb0}
	tcpResponse := []byte{0x0, 0x82, 0x0, 0x0, 0x0, 0x0, 0x4, 0x96, 0x0, 0x7b, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	// Response to a UDP port mapping request, the operation code 0x81 differs
	// from the TCP one (0x82).
	udpResponse := []byte{0x0, 0x81, 0x0, 0x0, 0x0, 0x0, 0x4, 0x96, 0x0, 0x7b, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	// Response to a TCP port mapping request for the internal port 456, and so
	// with the same operation code (0x82) as the one for the internal port 123.
	tcpResponseOtherInternalPort := []byte{
		0x0, 0x82, 0x0, 0x0, 0x0, 0x0, 0x4, 0x96, 0x1, 0xc8, 0x0, 0x0, 0x0, 0x0, 0x4, 0xb0,
	}

	testCases := map[string]struct {
		ctx                       context.Context
		gateway                   netip.Addr
		request                   []byte
		responseSize              uint
		expectedInternalPort      uint16
		initialConnectionDuration time.Duration
		maxRetries                uint
		exchanges                 []udpExchange
		closedPort                bool
		expectedResponse          []byte
		errTarget                 error
		errMessage                string
	}{
		"gateway_ip_unspecified": {
			gateway:    netip.IPv6Unspecified(),
			request:    []byte{0, 0},
			maxRetries: 1,
			errMessage: "gateway IP is unspecified",
		},
		"request_too_small": {
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   []byte{0},
			initialConnectionDuration: time.Nanosecond, // doesn't matter
			maxRetries:                1,
			errMessage: `checking request: message size is too small: ` +
				`need at least 2 bytes and got 1 byte\(s\)`,
		},
		"write_error": {
			ctx:        context.Background(),
			gateway:    netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:    []byte{0, 0},
			maxRetries: 1,
			errTarget:  os.ErrDeadlineExceeded,
			errMessage: `connection failed: failed attempts: writing to connection: ` +
				`write udp 127.0.0.1:[1-9][0-9]{0,4}->127.0.0.1:[1-9][0-9]{0,4}: ` +
				`i/o timeout \(try 1\)`,
		},
		"call_error": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   []byte{0, 1},
			initialConnectionDuration: 100 * time.Millisecond, // enough margin for the server to read the request under load
			maxRetries:                1,
			exchanges: []udpExchange{
				{request: []byte{0, 1}, close: true},
			},
			errTarget: os.ErrDeadlineExceeded,
			errMessage: "connection failed: failed attempts: " +
				"read udp 127.0.0.1:[1-9][0-9]{0,4}->127.0.0.1:[1-9][0-9]{0,4}: i/o timeout \\(try 1\\)",
		},
		"read_connection_refused_retried": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   []byte{0, 1},
			initialConnectionDuration: 50 * time.Millisecond,
			maxRetries:                3,
			closedPort:                true,
			errTarget:                 syscall.ECONNREFUSED,
			errMessage: "connection failed: failed attempts: " +
				"read udp 127.0.0.1:[1-9][0-9]{0,4}->127.0.0.1:[1-9][0-9]{0,4}: " +
				"recvfrom: connection refused \\(tries 1, 2, 3\\)",
		},
		"response_too_small_discarded": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   []byte{0, 0},
			responseSize:              12,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:        []byte{0, 0},
				strayResponses: [][]byte{{1}},
				response:       []byte{0x0, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x10, 192, 168, 1, 12},
			}},
			expectedResponse: []byte{0x0, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x10, 192, 168, 1, 12},
		},
		"response_size_unexpected_discarded": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:        tcpRequest,
				strayResponses: [][]byte{{0x0, 0x82, 0x0, 0x0}}, // size 4
				response:       tcpResponse,
			}},
			expectedResponse: tcpResponse,
		},
		"unknown_protocol_version_discarded": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request: tcpRequest,
				strayResponses: [][]byte{
					{0x1, 0x82, 0x0, 0x0, 0x0, 0x14, 0x4, 0x96, 0x0, 0x7b, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
				},
				response: tcpResponse,
			}},
			expectedResponse: tcpResponse,
		},
		// See https://github.com/qdm12/gluetun/issues/3569: a slow gateway
		// replies to every retransmission of a request, and the late duplicate
		// reply of the previous request (the UDP port mapping one) can reach the
		// socket of the current request (the TCP port mapping one) when the
		// ephemeral source port has been reused. It must be discarded, and the
		// client must keep reading for its own response.
		"late_duplicate_response_of_other_mapping_discarded": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:        tcpRequest,
				strayResponses: [][]byte{udpResponse},
				response:       tcpResponse,
			}},
			expectedResponse: tcpResponse,
		},
		// The requests share a single UDP connection, so the late duplicate
		// response to a request for another internal port reaches the current
		// request for sure, and has to be discarded even though it has the very
		// same operation code.
		"late_duplicate_response_of_other_internal_port_discarded": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:        tcpRequest,
				strayResponses: [][]byte{tcpResponseOtherInternalPort},
				response:       tcpResponse,
			}},
			expectedResponse: tcpResponse,
		},
		"other_internal_port_response_only": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:        tcpRequest,
				strayResponses: [][]byte{tcpResponseOtherInternalPort},
				close:          true,
			}},
			errMessage: "connection failed: failed attempts: " +
				"internal port is unexpected: expected 123 and got 456; " +
				`read udp 127.0.0.1:[0-9]+->127.0.0.1:[0-9]+: i/o timeout ` +
				"\\(try 1\\)",
		},
		"all_packets_discarded": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:        tcpRequest,
				strayResponses: [][]byte{udpResponse},
				close:          true,
			}},
			errMessage: "connection failed: failed attempts: " +
				"operation code is unexpected: expected 0x82 and got 0x81; " +
				`read udp 127.0.0.1:[0-9]+->127.0.0.1:[0-9]+: i/o timeout ` +
				"\\(try 1\\)",
		},
		"failure_result_code": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:  tcpRequest,
				response: []byte{0x0, 0x82, 0x0, 0x11, 0x0, 0x14, 0x4, 0x96, 0x0, 0x7b, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			}},
			errMessage: "checking response: result code: result code is unknown: 17",
		},
		"success": {
			ctx:                       context.Background(),
			gateway:                   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			request:                   tcpRequest,
			responseSize:              16,
			expectedInternalPort:      123,
			initialConnectionDuration: initialConnectionDuration,
			maxRetries:                1,
			exchanges: []udpExchange{{
				request:  tcpRequest,
				response: tcpResponse,
			}},
			expectedResponse: tcpResponse,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var serverPort uint16
			switch {
			case testCase.closedPort:
				serverPort = reserveClosedPort(t)
			default:
				remoteAddress := launchUDPServer(t, testCase.exchanges)
				serverPort = uint16(remoteAddress.Port) //nolint:gosec
			}

			client := Client{
				serverPort:                serverPort,
				initialConnectionDuration: testCase.initialConnectionDuration,
				maxRetries:                testCase.maxRetries,
			}
			defer func() { _ = client.Close() }()

			response, err := client.rpc(testCase.ctx, testCase.gateway,
				testCase.request, testCase.responseSize, testCase.expectedInternalPort)

			if testCase.errMessage != "" {
				assert.Regexp(t, "^"+testCase.errMessage+"$", err.Error())
			} else {
				assert.NoError(t, err)
			}
			if testCase.errTarget != nil {
				// No attempt got an answer: the error is a connection failure
				// wrapping the network error of the last attempt.
				var connectionFailed *connectionFailedError
				assert.ErrorAs(t, err, &connectionFailed)
				assert.ErrorIs(t, err, testCase.errTarget)
			}
			assert.Equal(t, testCase.expectedResponse, response)
		})
	}
}

func Test_dedupFailedAttempts(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		failedAttempts []string
		expected       string
	}{
		"empty": {},
		"single_attempt": {
			failedAttempts: []string{"test"},
			expected:       "test (try 1)",
		},
		"multiple_same_attempts": {
			failedAttempts: []string{"test", "test", "test"},
			expected:       "test (tries 1, 2, 3)",
		},
		"multiple_different_attempts": {
			failedAttempts: []string{"test1", "test2", "test3"},
			expected:       "test1 (try 1); test2 (try 2); test3 (try 3)",
		},
		"soup_mix": {
			failedAttempts: []string{"test1", "test2", "test1", "test3", "test2"},
			expected:       "test1 (tries 1, 3); test2 (tries 2, 5); test3 (try 4)",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			actual := dedupFailedAttempts(testCase.failedAttempts)
			assert.Equal(t, testCase.expected, actual)
		})
	}
}
