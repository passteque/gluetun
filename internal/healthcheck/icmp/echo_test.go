package icmp

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func Test_receiveEchoReply(t *testing.T) {
	t.Parallel()

	errTest := errors.New("test error")

	testCases := map[string]struct {
		ipVersion  string
		makeConn   func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn
		makeLogger func(ctrl *gomock.Controller) *MockLogger
		data       []byte
		err        error
	}{
		"read_error": {
			ipVersion: "v4",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				conn.EXPECT().ReadFrom(buffer).Return(0, nil, errTest)
				return conn
			},
			makeLogger: func(_ *gomock.Controller) *MockLogger {
				return nil
			},
			err: errTest,
		},
		"echo_reply": {
			ipVersion: "v4",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
					return copy(buffer, []byte{0, 0, 0, 0, 0, 10, 0, 20, 1, 2, 3}), &net.IPAddr{IP: net.IP{1, 1, 1, 1}}, nil
				})
				return conn
			},
			makeLogger: func(_ *gomock.Controller) *MockLogger {
				return nil
			},
			data: []byte{1, 2, 3},
		},
		"malformed_message_ignored": {
			ipVersion: "v4",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				gomock.InOrder(
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0}), &net.IPAddr{IP: net.IP{2, 2, 2, 2}}, nil
					}),
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0, 0, 0, 10, 0, 20, 1, 2, 3}), &net.IPAddr{IP: net.IP{1, 1, 1, 1}}, nil
					}),
				)
				return conn
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ignoring malformed ICMP message: %s "+
					"(return address %s, expected id %d and seq %d)",
					errors.New("message too short"), &net.IPAddr{IP: net.IP{2, 2, 2, 2}}, 10, 20)
				return logger
			},
			data: []byte{1, 2, 3},
		},
		"other_id_ignored": {
			ipVersion: "v4",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				gomock.InOrder(
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0, 0, 0, 11, 0, 21, 4}), &net.IPAddr{IP: net.IP{2, 2, 2, 2}}, nil
					}),
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0, 0, 0, 10, 0, 20, 1, 2, 3}), &net.IPAddr{IP: net.IP{1, 1, 1, 1}}, nil
					}),
				)
				return conn
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ignoring ICMP echo reply mismatching expected id %d "+
					"(id: %d, seq: %d, type: %d, code: %d, length: %d, return address %s)",
					10, 11, 21, ipv4.ICMPTypeEchoReply, 0, 9, &net.IPAddr{IP: net.IP{2, 2, 2, 2}})
				return logger
			},
			data: []byte{1, 2, 3},
		},
		"other_sequence_number_ignored": {
			ipVersion: "v4",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				gomock.InOrder(
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0, 0, 0, 10, 0, 19, 4}), &net.IPAddr{IP: net.IP{1, 1, 1, 1}}, nil
					}),
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0, 0, 0, 10, 0, 20, 1, 2, 3}), &net.IPAddr{IP: net.IP{1, 1, 1, 1}}, nil
					}),
				)
				return conn
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Warnf("ignoring ICMP echo reply mismatching expected sequence number %d "+
					"(id: %d, seq: %d, type: %d, code: %d, length: %d, return address %s)",
					20, 10, 19, ipv4.ICMPTypeEchoReply, 0, 9, &net.IPAddr{IP: net.IP{1, 1, 1, 1}})
				return logger
			},
			data: []byte{1, 2, 3},
		},
		"other_message_type_ignored": {
			ipVersion: "v4",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				gomock.InOrder(
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{14, 0, 0, 0, 5, 6}), &net.IPAddr{IP: net.IP{2, 2, 2, 2}}, nil
					}),
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{0, 0, 0, 0, 0, 10, 0, 20, 1, 2, 3}), &net.IPAddr{IP: net.IP{1, 1, 1, 1}}, nil
					}),
				)
				return conn
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ignoring ICMP message with body type %T "+
					"(type: %d, code: %d, return address %s, expected id %d and seq %d)",
					&icmp.RawBody{Data: []byte{5, 6}}, ipv4.ICMPTypeTimestampReply, 0,
					&net.IPAddr{IP: net.IP{2, 2, 2, 2}}, 10, 20)
				return logger
			},
			data: []byte{1, 2, 3},
		},
		"other_message_type_ignored_ipv6": {
			ipVersion: "v6",
			makeConn: func(ctrl *gomock.Controller, buffer []byte) *MockPacketConn {
				conn := NewMockPacketConn(ctrl)
				gomock.InOrder(
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{135, 0, 0, 0, 5, 6}), &net.IPAddr{IP: net.IPv6linklocalallrouters}, nil
					}),
					conn.EXPECT().ReadFrom(buffer).DoAndReturn(func(buffer []byte) (int, net.Addr, error) {
						return copy(buffer, []byte{129, 0, 0, 0, 0, 10, 0, 20, 1, 2, 3}), &net.IPAddr{IP: net.IPv6loopback}, nil
					}),
				)
				return conn
			},
			makeLogger: func(ctrl *gomock.Controller) *MockLogger {
				logger := NewMockLogger(ctrl)
				logger.EXPECT().Debugf("ignoring ICMP message with body type %T "+
					"(type: %d, code: %d, return address %s, expected id %d and seq %d)",
					&icmp.RawBody{Data: []byte{5, 6}}, ipv6.ICMPTypeNeighborSolicitation, 0,
					&net.IPAddr{IP: net.IPv6linklocalallrouters}, 10, 20)
				return logger
			},
			data: []byte{1, 2, 3},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)

			const id, seq = 10, 20
			buffer := make([]byte, 20)
			conn := testCase.makeConn(ctrl, buffer)
			logger := testCase.makeLogger(ctrl)

			data, err := receiveEchoReply(conn, id, seq, buffer, testCase.ipVersion, logger)

			assert.ErrorIs(t, err, testCase.err)
			assert.Equal(t, testCase.data, data)
		})
	}
}
