package tcp

import (
	"testing"

	"github.com/qdm12/gluetun/internal/pmtud/constants"
	"github.com/stretchr/testify/assert"
)

func Test_highestTestableMTU(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		mss            uint32
		ipv4           bool
		maxPossibleMTU uint32
		expectedMTU    uint32
	}{
		"server_mss_below_max_ipv4": {
			mss:            1400,
			ipv4:           true,
			maxPossibleMTU: constants.MaxEthernetFrameSize,
			expectedMTU:    1440,
		},
		"server_mss_above_max_ipv4": {
			mss:            61440,
			ipv4:           true,
			maxPossibleMTU: constants.MaxEthernetFrameSize,
			expectedMTU:    constants.MaxEthernetFrameSize,
		},
		"server_mss_fitting_max_ipv4": {
			mss:            1460,
			ipv4:           true,
			maxPossibleMTU: constants.MaxEthernetFrameSize,
			expectedMTU:    constants.MaxEthernetFrameSize,
		},
		"server_mss_below_max_ipv6": {
			mss:            1220,
			ipv4:           false,
			maxPossibleMTU: constants.MaxEthernetFrameSize,
			expectedMTU:    constants.MinIPv6MTU,
		},
		"server_mss_above_max_ipv6": {
			mss:            61440,
			ipv4:           false,
			maxPossibleMTU: constants.MinIPv6MTU,
			expectedMTU:    constants.MinIPv6MTU,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mtu := highestTestableMTU(testCase.mss, testCase.ipv4, testCase.maxPossibleMTU)

			assert.Equal(t, testCase.expectedMTU, mtu)
		})
	}
}
