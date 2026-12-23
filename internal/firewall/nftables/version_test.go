//go:build linux

package nftables

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func Test_Firewall_Version(t *testing.T) {
	t.Parallel()

	var uts unix.Utsname
	err := unix.Uname(&uts)
	require.NoError(t, err)
	expected := "kernel " + unix.ByteSliceToString(uts.Release[:])

	f := new(Firewall)

	version, err := f.Version(t.Context())

	assert.NoError(t, err)
	assert.Equal(t, expected, version)
}
