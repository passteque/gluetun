package amneziawg

import (
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/qdm12/gluetun/internal/wireguard"
	"github.com/stretchr/testify/require"
)

func Test_Settings_uapiConfig_device(t *testing.T) {
	t.Parallel()

	testTUN := tuntest.NewChannelTUN()
	// Keep the device down so configuring it does not open network sockets.
	<-testTUN.TUN().Events()
	engine := device.NewDevice(testTUN.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(engine.Close)
	configuration := Settings{
		Wireguard:                   wireguard.Settings{PublicKey: "oMNSf/zJ0pt1ciy+qIRk8Rlyfs9accwuRLnKd85Yl1Q="},
		JunkPacketCount:             4,
		JunkPacketMin:               20,
		JunkPacketMax:               60,
		PaddingS1:                   64,
		PaddingS2:                   64,
		PaddingS3:                   64,
		PaddingS4:                   64,
		HeaderH1:                    "101-109",
		HeaderH2:                    "201-209",
		HeaderH3:                    "301-309",
		HeaderH4:                    "401-409",
		InitPacketI1:                "<b 0x1234>",
		InitPacketI2:                "<r 8>",
		InitPacketI3:                "<rd 8>",
		InitPacketI4:                "<rc 8>",
		InitPacketI5:                "<t>",
		HeaderProtectionKey:         "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ=",
		ContentPaddingAddition:      [2]uint32{64, 128},
		RekeyAfterTime:              [2]uint32{110, 126},
		RekeyTimeout:                [2]uint32{5, 5},
		RejectAfterTime:             [2]uint32{170, 182},
		KeepaliveTimeout:            [2]uint32{12, 17},
		MaxHandshakeAttempts:        [2]uint32{3, 3},
		PersistentKeepaliveInterval: [2]uint32{25, 35},
		RandomTrailers:              true,
		DisableCookies:              true,
	}
	deviceConfig, err := configuration.uapiConfig()
	require.NoError(t, err)

	err = engine.IpcSet(deviceConfig)
	require.NoError(t, err)

	peerConfig, err := configuration.peerUAPIConfig()
	require.NoError(t, err)

	err = engine.IpcSet(peerConfig)
	require.NoError(t, err)

	actual, err := engine.IpcGet()
	require.NoError(t, err)

	// The device reads booleans back as 1, converts the base64 header protection
	// key to hexadecimal, and reports zeroed peer statistics because the device
	// is down and nothing has been sent to it.
	const expectedConfig = `jc=4
jmin=20
jmax=60
s1=64
s2=64
s3=64
s4=64
h1=101-109
h2=201-209
h3=301-309
h4=401-409
i1=<b 0x1234>
i2=<r 8>
i3=<rd 8>
i4=<rc 8>
i5=<t>
header_protection_key=0000000000000000000000000000000000000000000000000000000000000004
content_padding_addition=64-128
rekey_after_time=110-126
rekey_timeout=5
reject_after_time=170-182
keepalive_timeout=12-17
max_handshake_attempts=3
random_trailers=1
disable_cookies=1
public_key=a0c3527ffcc9d29b75722cbea88464f119727ecf5a71cc2e44b9ca77ce589754
preshared_key=0000000000000000000000000000000000000000000000000000000000000000
protocol_version=1
last_handshake_time_sec=0
last_handshake_time_nsec=0
tx_bytes=0
rx_bytes=0
persistent_keepalive_interval=25-35
`
	require.Equal(t, expectedConfig, actual)
}
