package settings

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func Test_Health_Validate(t *testing.T) {
	t.Parallel()

	const (
		shortDelay = 5 * time.Second
		longDelay  = 30 * time.Second
	)

	testCases := map[string]struct {
		settings   Health
		errMessage string
	}{
		"valid_settings": {
			settings: Health{
				ServerAddress:       "127.0.0.1:9999",
				ICMPTargetIPs:       []netip.Addr{netip.AddrFrom4([4]byte{1, 1, 1, 1})},
				SmallCheckType:      "icmp",
				RestartDelayInitial: new(shortDelay),
				RestartDelayMax:     new(longDelay),
				StartupDelay:        new(time.Duration(0)),
			},
		},
		"zero_restart_delay_initial": {
			settings: Health{
				ServerAddress:       "127.0.0.1:9999",
				SmallCheckType:      "icmp",
				RestartDelayInitial: new(time.Duration(0)),
				RestartDelayMax:     new(longDelay),
			},
			errMessage: "restart delay initial must be positive",
		},
		"non_positive_restart_delay_max": {
			settings: Health{
				ServerAddress:   "127.0.0.1:9999",
				SmallCheckType:  "icmp",
				RestartDelayMax: new(time.Duration(0)),
			},
			errMessage: "restart delay max must be positive",
		},
		"restart_delay_max_below_initial": {
			settings: Health{
				ServerAddress:       "127.0.0.1:9999",
				SmallCheckType:      "icmp",
				RestartDelayInitial: new(longDelay),
				RestartDelayMax:     new(shortDelay),
			},
			errMessage: "restart delay max cannot be less than restart delay initial",
		},
		"negative_startup_delay": {
			settings: Health{
				ServerAddress:  "127.0.0.1:9999",
				SmallCheckType: "icmp",
				StartupDelay:   new(-shortDelay),
			},
			errMessage: "startup delay cannot be negative",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := testCase.settings.Validate()

			if testCase.errMessage != "" {
				assert.ErrorContains(t, err, testCase.errMessage)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
