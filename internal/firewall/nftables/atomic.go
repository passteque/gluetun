//go:build linux

package nftables

import (
	"context"
	"fmt"
)

// SaveAndRestore removes the table owned by gluetun if a previous session left
// one behind, and returns a function which removes it again. The returned
// function is called when the firewall is disabled, and when the enable
// sequence fails halfway through.
//
// Nothing is saved, unlike with the iptables backend which inserts its rules in
// the built-in chains of the host: the nftables backend only ever writes in the
// table it owns, and the kernel applies each flushed batch of netlink messages
// as a single atomic transaction. Rolling back is therefore removing that
// table, which is atomic in itself, and leaves the tables of other programs
// untouched.
func (f *Firewall) SaveAndRestore(_ context.Context) (restore func(context.Context), err error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	conn, err := f.dial()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}

	// The owned table can only exist if a previous session did not remove it,
	// for example after a crash, in which case it is stale by definition. The
	// tracked rules are dropped as well, since they are gone with the table.
	f.rules = nil
	err = f.removeOwnedTable(conn)
	if err != nil {
		return nil, fmt.Errorf("removing stale %s table: %w", gluetunTableName, err)
	}

	// The caller of the returned function does not hold the mutex.
	return func(context.Context) {
		f.mutex.Lock()
		defer f.mutex.Unlock()

		conn, err := f.dial()
		if err != nil {
			f.logger.Warnf("creating nftables connection to remove the %s table: %s",
				gluetunTableName, err)
			return
		}
		err = f.removeOwnedTable(conn)
		if err != nil {
			f.logger.Warnf("removing the %s table: %s", gluetunTableName, err)
			return
		}
		// The tracked rules are gone with the table. When the removal fails,
		// the table is still there with its rules, and a later call to
		// [Firewall.SaveAndRestore] will remove it and drop them again.
		f.rules = nil
	}, nil
}

// removeOwnedTable removes the table owned by gluetun, if it exists. Removing a
// table removes its chains and rules in a single netlink operation.
func (f *Firewall) removeOwnedTable(conn conn) error {
	table, found, err := getGluetunTable(conn)
	if err != nil {
		return fmt.Errorf("getting gluetun table: %w", err)
	} else if !found {
		return nil
	}

	conn.DelTable(table)

	err = conn.Flush()
	if err != nil {
		return fmt.Errorf("flushing: %w", err)
	}
	return nil
}
