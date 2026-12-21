//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"

	"github.com/google/nftables"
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

// Version obtains the version of the installed nftables.
func (f *Firewall) Version(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "nft", "--version")
	output, err := f.runner.Run(cmd)
	if err != nil {
		return "", fmt.Errorf("running nft --version: %w", err)
	}

	version := strings.TrimSpace(output)
	if version == "" {
		return "", errors.New("nft version string is empty")
	}
	return version, nil
}

// RunUserPostRules warns that the user defined post firewall rules file is
// ignored, and does nothing. The file is written for the iptables firewall
// backend, and running commands from it is not supported here because each
// command would be a separate transaction, outside of the atomic batches used
// to build the ruleset.
//
// To apply custom rules with this backend, run the nft command from a VPN up
// command script, for example VPN_COMMAND_UP, or use the iptables firewall
// backend with FIREWALL_IMPLEMENTATION=iptables.
func (f *Firewall) RunUserPostRules(_ context.Context, filepath string) error {
	file, err := os.Open(filepath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("opening user rules file: %w", err)
	}
	defer func() { _ = file.Close() }()

	// The file is written by the user, and is only read to know if it has
	// anything to run, so it is not read past an arbitrary yet generous size.
	const maxFileSize = 16 * 1024
	content, err := io.ReadAll(io.LimitReader(file, maxFileSize))
	if err != nil {
		return fmt.Errorf("reading user rules file: %w", err)
	}

	if !hasCommand(content) {
		return nil
	}

	f.logger.Warnf("ignoring user rules file %s: the nftables firewall backend does not run "+
		"commands from it. Run nft from a vpn up command script such as VPN_COMMAND_UP, "+
		"or use the iptables firewall backend with FIREWALL_IMPLEMENTATION=iptables", filepath)

	return nil
}

// hasCommand returns true if the content of a user rules file has at least one
// line which is neither empty nor a comment.
func hasCommand(content []byte) bool {
	for line := range strings.SplitSeq(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return true
	}

	return false
}
