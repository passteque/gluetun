//go:build linux && !integration

// This file has no counterpart for the integration build, on purpose: the tests
// of that build send their packets to public servers of the Internet, and a
// private network namespace has no route to them. They keep running in the
// network namespace of the host, where the iptables rules they add are removed
// by the code under test as soon as the probe ends.

package tcp

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"

	"github.com/qdm12/gluetun/internal/netlink"
)

// privateNetnsEnv tells a test binary it already runs inside the private
// network namespace created for it, and must not create another one.
const privateNetnsEnv = "GLUETUN_TEST_PRIVATE_NETNS"

// TestMain runs the tests of the package in a private network namespace, so
// that they leave the ruleset of the host alone.
//
// The probes are made over the loopback interface with raw sockets, and they
// drop the outgoing TCP RST packets of the host with iptables, through
// firewalltest.New. Each probe appends one rule to the OUTPUT chain, matching
// the source and destination port pair it uses, and removes it when it ends.
// A rule stays behind when the test binary dies before the removal, for example
// when the -timeout flag of go test panics, and the rules of the host then
// apply to the runs of the following days: a port pair is eventually used
// twice, the RST packet answering the SYN of a probe is dropped, and the probe
// hangs until it is killed by the very same timeout flag, leaking one more rule
// for the next run to inherit.
//
// The namespace is created with unshare(1), since the network namespace of a
// process is a per-thread attribute: unshare(2) would move the thread calling
// it only, and the goroutines of the tests run on every thread of the process.
// The tests are therefore run by a second copy of the test binary, whose every
// thread descends from the one created in the new namespace.
//
// Without unshare(1), or when the runtime refuses the creation of a namespace,
// for example in the test containers of the continuous integration which run
// under a seccomp profile denying unprivileged user namespaces, the tests run
// as they always did. Those containers each get their own network namespace,
// so nothing is leaked there.
func TestMain(m *testing.M) {
	if os.Getenv(privateNetnsEnv) == "1" {
		err := setUpLoopback()
		if err != nil {
			fmt.Fprintln(os.Stderr, "running the tests in the private network namespace:", err)
			os.Exit(1)
		}

		os.Exit(m.Run())
	}

	unsharePath, err := exec.LookPath("unshare")
	if err != nil {
		fmt.Fprintln(os.Stderr, "unshare not found: running the tests in the network namespace of the host,"+
			" which the iptables rules of the probes modify")

		os.Exit(m.Run())
	}

	err = probePrivateNetns(unsharePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: running the tests in the network namespace of the host,"+
			" which the iptables rules of the probes modify\n", err)

		os.Exit(m.Run())
	}

	code, err := runInPrivateNetns(unsharePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "running the tests in a private network namespace:", err)
	}

	os.Exit(code)
}

// probePrivateNetns asks unshare(1) to create the private namespace and to run
// a command which does nothing in it, to check the kernel and the runtime allow
// it before running the whole suite through it. The test containers of the
// continuous integration run under a seccomp profile which refuses the
// CLONE_NEWUSER flag of unprivileged user namespaces, and without CAP_SYS_ADMIN
// the CLONE_NEWNET flag is refused too, both with EPERM. The error carries the
// message of unshare(1), which names the refused flags and their number.
func probePrivateNetns(unsharePath string) (err error) {
	probeCmd := exec.Command(unsharePath, "-r", "-n", "--", "/bin/sh", "-c", "exit 0")
	stderr := new(bytes.Buffer)
	probeCmd.Stderr = stderr

	err = probeCmd.Run()
	if err == nil {
		return nil
	}

	message := strings.TrimSpace(stderr.String())
	if message == "" {
		return fmt.Errorf("probing the creation of a private network namespace with %s: %w", unsharePath, err)
	}

	return fmt.Errorf("probing the creation of a private network namespace with %s: %w: %s", unsharePath, err, message)
}

// runInPrivateNetns executes the test binary again, with unshare(1), and
// returns the exit code of the executed tests.
func runInPrivateNetns(unsharePath string) (code int, err error) {
	testBinary, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("finding the path of the test binary: %w", err)
	}

	// The -r flag maps the user and group of the caller onto the root user of
	// the new user namespace, which the raw sockets and the iptables commands
	// of the tests need, and which makes the files written by the tests belong
	// to the caller. The -n flag creates the network namespace itself.
	unshareArgs := make([]string, 0, len(os.Args)+4)
	unshareArgs = append(unshareArgs, "-r", "-n", "--", testBinary)
	unshareArgs = append(unshareArgs, os.Args[1:]...)
	cmd := exec.Command(unsharePath, unshareArgs...)
	cmd.Env = append(os.Environ(), privateNetnsEnv+"=1")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	err = cmd.Start()
	if err != nil {
		return 1, fmt.Errorf("starting %s: %w", unsharePath, err)
	}

	// The tests are interrupted with the signal sent to go test, which reaches
	// this process and not the one running the tests. Without the forwarding,
	// the tests would keep running, and printing, after this process died.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupts)

	waited := make(chan error, 1)
	go func() {
		waited <- cmd.Wait()
	}()

	select {
	case err = <-waited:
	case sig := <-interrupts:
		signal.Stop(interrupts)
		signalErr := cmd.Process.Signal(sig)
		if signalErr != nil {
			fmt.Fprintln(os.Stderr, "forwarding the interrupt to the tests:", signalErr)
		}
		err = <-waited
	}

	if err == nil {
		return 0, nil
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		// The tests failed, which the caller reports on its own output.
		return exitErr.ExitCode(), nil
	}

	return 1, fmt.Errorf("waiting for %s: %w", unsharePath, err)
}

// setUpLoopback brings the loopback interface up, since a new network namespace
// starts with it down, and every probe of the package is sent over it.
func setUpLoopback() (err error) {
	netlinker := netlink.New(&noopLogger{})
	loopback, err := netlinker.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("finding the loopback interface: %w", err)
	}

	err = netlinker.LinkSetUp(loopback.Index)
	if err != nil {
		return fmt.Errorf("setting the loopback interface up: %w", err)
	}

	return nil
}
