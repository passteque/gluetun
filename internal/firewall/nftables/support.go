//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// IsSupported returns true if nftables is supported on the system, false
// otherwise.
func IsSupported() bool {
	conn, err := nftables.New()
	if err != nil {
		return false
	}

	_, err = conn.ListTables()
	return err == nil
}

// Version returns the version of the nftables kernel subsystem. The nf_tables
// netlink API exposes no version of its own, and the nft command reports the
// version of the userspace tool, which is irrelevant for this backend that
// speaks netlink directly. The kernel release is reported instead, since it
// determines the features of the nf_tables subsystem.
func (f *Firewall) Version(_ context.Context) (string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", fmt.Errorf("getting kernel release: %w", err)
	}

	return "kernel " + unix.ByteSliceToString(uts.Release[:]), nil
}

// RunUserPostRules returns an error if the user defined post firewall rules
// file exists, and does nothing otherwise. The file is written for the
// iptables firewall backend, and running commands from it is not supported
// here because each command would be a separate transaction, outside of the
// atomic batches used to build the ruleset.
//
// To apply custom rules with this backend, run the nft command from a VPN up
// command script, for example VPN_COMMAND_UP, or use the iptables firewall
// backend with FIREWALL_IMPLEMENTATION=iptables.
func (f *Firewall) RunUserPostRules(_ context.Context, filepath string) error {
	_, err := os.Stat(filepath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("stating user rules file: %w", err)
	}

	return fmt.Errorf("user rules file %s exists: the nftables firewall backend does not run "+
		"commands from it. Run nft from a vpn up command script such as VPN_COMMAND_UP, "+
		"or use the iptables firewall backend with FIREWALL_IMPLEMENTATION=iptables", filepath)
}
