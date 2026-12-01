package natpmp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrRequestSizeTooSmall = errors.New("message size is too small")

func checkRequest(request []byte) (err error) {
	const minMessageSize = 2 // version number + operation code
	if len(request) < minMessageSize {
		return fmt.Errorf("%w: need at least %d bytes and got %d byte(s)",
			ErrRequestSizeTooSmall, minMessageSize, len(request))
	}

	return nil
}

var (
	ErrResponseSizeTooSmall    = errors.New("response size is too small")
	ErrResponseSizeUnexpected  = errors.New("response size is unexpected")
	ErrProtocolVersionUnknown  = errors.New("protocol version is unknown")
	ErrOperationCodeUnexpected = errors.New("operation code is unexpected")
)

// checkResponse verifies the response packet is the one expected for the
// request, based on its size, protocol version, operation code and internal
// port. The operation code of a response MUST match the one of the request,
// see https://www.ietf.org/rfc/rfc6886.html#section-3.3
// NAT-PMP has no transaction id to correlate a response with its request, so a
// port mapping response is also matched against the internal port it echoes.
// Pass noInternalPort when there is no port to match: the response to an
// external address request carries no port, and the response to a mapping
// request for the internal port 0 echoes 0 whatever the gateway does.
// It does not check the result code: a response with a non-zero result code is
// a valid response to the request, see checkResponseResultCode.
// A non-nil error means the packet is not the response to the request, for
// example the late duplicate response to another request, with the same
// operation code but for another internal port. Like a packet coming from
// another source IP address, it has to be silently discarded and the client has
// to keep listening for the expected response.
func checkResponse(response []byte, expectedOperationCode byte,
	expectedResponseSize uint, expectedInternalPort uint16,
) (err error) {
	const minResponseSize = 4
	if len(response) < minResponseSize {
		return fmt.Errorf("%w: need at least %d bytes and got %d byte(s)",
			ErrResponseSizeTooSmall, minResponseSize, len(response))
	}

	if uint(len(response)) != expectedResponseSize {
		return fmt.Errorf("%w: expected %d bytes and got %d byte(s)",
			ErrResponseSizeUnexpected, expectedResponseSize, len(response))
	}

	protocolVersion := response[0]
	if protocolVersion != 0 {
		return fmt.Errorf("%w: %d", ErrProtocolVersionUnknown, protocolVersion)
	}

	operationCode := response[1]
	if operationCode != expectedOperationCode {
		return fmt.Errorf("%w: expected 0x%x and got 0x%x",
			ErrOperationCodeUnexpected, expectedOperationCode, operationCode)
	}

	if expectedInternalPort != noInternalPort {
		// A port mapping response is 16 bytes long, so the size check above
		// guarantees the response holds the echoed internal port.
		const internalPortStart, internalPortEnd = 8, 10
		internalPort := binary.BigEndian.Uint16(response[internalPortStart:internalPortEnd])
		if internalPort != expectedInternalPort {
			return fmt.Errorf("internal port is unexpected: expected %d and got %d",
				expectedInternalPort, internalPort)
		}
	}

	return nil
}

// checkResponseResultCode checks the result code of a response validated by
// checkResponse, and returns a wrapped error if it is not a success (0).
func checkResponseResultCode(response []byte) (err error) {
	resultCode := binary.BigEndian.Uint16(response[2:4])
	err = checkResultCode(resultCode)
	if err != nil {
		return fmt.Errorf("result code: %w", err)
	}

	return nil
}

var (
	ErrVersionNotSupported       = errors.New("version is not supported")
	ErrNotAuthorized             = errors.New("not authorized")
	ErrNetworkFailure            = errors.New("network failure")
	ErrOutOfResources            = errors.New("out of resources")
	ErrOperationCodeNotSupported = errors.New("operation code is not supported")
	ErrResultCodeUnknown         = errors.New("result code is unknown")
)

// checkResultCode checks the result code and returns an error
// if the result code is not a success (0).
// See https://www.ietf.org/rfc/rfc6886.html#section-3.5
//
//nolint:mnd
func checkResultCode(resultCode uint16) (err error) {
	switch resultCode {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%w", ErrVersionNotSupported)
	case 2:
		return fmt.Errorf("%w", ErrNotAuthorized)
	case 3:
		return fmt.Errorf("%w", ErrNetworkFailure)
	case 4:
		return fmt.Errorf("%w", ErrOutOfResources)
	case 5:
		return fmt.Errorf("%w", ErrOperationCodeNotSupported)
	default:
		return fmt.Errorf("%w: %d", ErrResultCodeUnknown, resultCode)
	}
}
