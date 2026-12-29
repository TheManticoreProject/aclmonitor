package mode_monitor

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/aclmonitor/acls"
	"github.com/TheManticoreProject/aclmonitor/config"
	"github.com/TheManticoreProject/aclmonitor/utils"
)

// randomDelayLowerBoundMs and randomDelayUpperBoundMs bound, in milliseconds, the
// delay picked before each reading when --randomize-delay is set. They are counted in
// milliseconds rather than as durations so the span stays well inside an int on a
// 32-bit build, where a nanosecond span of several seconds would overflow.
const (
	randomDelayLowerBoundMs = 1000
	randomDelayUpperBoundMs = 5000
)

// Run watches the security descriptors of the domain until the process is
// interrupted.
//
// It works by reading the descriptor of every object in scope, then comparing the
// latest reading with the previous one. A change is therefore seen at the next
// reading after it lands, and the refresh rate is bounded by how long a full
// enumeration of the search bases takes.
//
// Parameters:
//
//	network (config.Network): The domain controller address and LDAP options.
//	auth (config.Authentication): The bind identity and optional secret.
//	searchBase (string): The base DN, or empty to read every naming context.
//	ldapFilter (string): The LDAP search filter.
//	includeSACL (bool): Request the SACL alongside the DACL.
//	timeDelay (int): The pause between readings in seconds.
//	randomizeDelay (bool): Randomize the pause between readings.
//	ignoreInherited (bool): Skip changes to inherited ACEs.
//	onlyNotable (bool): Show only changes that affect control of an object or identity.
//	trustee (string): Show ACEs matching this trustee.
//	showSDDL (bool): Include the before and after SDDL in the report.
//	debug (bool): Enable diagnostic output.
//
// Returns:
//
//	nil when the monitoring was interrupted, an error if connecting to the domain
//	controller or reading from it failed.
func Run(network config.Network, auth config.Authentication, searchBase, ldapFilter string, includeSACL bool,
	timeDelay int, randomizeDelay, ignoreInherited, onlyNotable bool, trustee string, showSDDL, debug bool,
) (runErr error) {
	// Limit the polling rate even when the caller asks for a shorter delay.
	if timeDelay < 1 {
		logger.Warn(fmt.Sprintf("A delay of %d seconds is not usable, falling back to 1 second.", timeDelay))
		timeDelay = 1
	}

	ldapSession, err := utils.PrepareDirectory(network, auth)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Restore the default signal action after the first interrupt.
	restoreSignals := context.AfterFunc(ctx, stop)
	defer restoreSignals()
	defer func() {
		if ctx.Err() != nil {
			logger.Print("[>] Interrupted, stopping.")
			runErr = nil
		}
	}()

	if err := ldapSession.Connect(ctx); err != nil {
		return err
	}
	defer ldapSession.Close()

	searchBases, err := utils.ResolveSearchBases(ldapSession, searchBase)
	if err != nil {
		return err
	}
	scope := acls.Scope{SearchBases: searchBases, LDAPFilter: ldapFilter, IncludeSACL: includeSACL}
	utils.AnnounceSearchBases(searchBases)

	if includeSACL {
		logger.Print("[>] The SACL is included in the readings, which needs SeSecurityPrivilege on the domain controller.")
	}

	previousSnapshot, err := takeSnapshotReconnecting(ctx, ldapSession, scope, network.DomainController, debug)
	if err != nil {
		return err
	}
	previousSnapshot.WarnUnreadable()
	logger.Print(fmt.Sprintf("[>] Security descriptors in the initial reading: \x1b[93m%d\x1b[0m.", len(previousSnapshot.Objects)))

	// The resolver is built once and kept for the run: it caches every name it looks
	// up, so a trustee that lives outside the monitored scope costs one query rather
	// than one per cycle.
	resolver := acls.NewResolver(previousSnapshot, auth.Domain, ldapSession, searchBases)

	diffOptions := acls.DiffOptions{IgnoreInherited: ignoreInherited, IncludeSACL: includeSACL}
	renderOptions := acls.RenderOptions{ShowSDDL: showSDDL}
	reporting := acls.Reporting{OnlyNotable: onlyNotable, Trustee: trustee}

	logger.Print("[>] Listening for security descriptor changes ...")
	for {
		delay := nextDelay(timeDelay, randomizeDelay)
		if debug {
			logger.Debug(fmt.Sprintf("Waiting %s before the next reading", delay))
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}

		currentSnapshot, err := takeSnapshotReconnecting(ctx, ldapSession, scope, network.DomainController, debug)
		if err != nil {
			return err
		}

		if currentSnapshot.UnreadableDescriptors != previousSnapshot.UnreadableDescriptors {
			currentSnapshot.WarnUnreadable()
		}

		// The index grows as objects are created, so the resolver is refreshed with
		// the newest one rather than answering forever from the first reading.
		resolver.UseIndex(currentSnapshot.Identities)

		changes := acls.Diff(previousSnapshot, currentSnapshot, diffOptions)
		for _, change := range acls.FilterChanges(changes, reporting, resolver) {
			if ctx.Err() != nil {
				return nil
			}
			acls.Render(change, resolver, renderOptions)
		}

		previousSnapshot = currentSnapshot
	}
}

// takeSnapshotReconnecting takes a reading, reconnecting once and retrying if it
// fails.
//
// A monitoring run is meant to last hours, over which the domain controller will drop
// the connection at some point. That is not a reason to abandon the run, so a failed
// reading is retried once on a fresh connection, and only a second failure ends it.
//
// Parameters:
//
//	ctx (context.Context): Cancels reads and stops retries during shutdown.
//	ldapSession (*utils.DirectorySession): The LDAP session to query.
//	scope (acls.Scope): The search settings for the reading.
//	domainController (string): The server name to report during reconnection.
//	debug (bool): Enable diagnostic output.
//
// Returns:
//
//	The reading, or an error if it failed twice.
func takeSnapshotReconnecting(ctx context.Context, ldapSession *utils.DirectorySession, scope acls.Scope, domainController string, debug bool) (*acls.Snapshot, error) {
	snapshot, err := acls.TakeSnapshot(ldapSession, scope, debug)
	if err == nil || ctx.Err() != nil || errors.Is(err, acls.ErrNoReadableDescriptors) {
		return snapshot, err
	}

	logger.Warn(fmt.Sprintf("Reading failed (%s), reconnecting to %s ...", err, domainController))

	if err := ldapSession.Reconnect(); err != nil {
		return nil, fmt.Errorf("error reconnecting to LDAP server: %w", err)
	}

	return acls.TakeSnapshot(ldapSession, scope, debug)
}

// nextDelay returns how long to wait before the next reading.
//
// Parameters:
//
//	timeDelay (int): The fixed pause in seconds.
//	randomizeDelay (bool): Choose a random delay instead.
//
// Returns:
//
//	The delay to wait.
func nextDelay(timeDelay int, randomizeDelay bool) time.Duration {
	if randomizeDelay {
		span := randomDelayUpperBoundMs - randomDelayLowerBoundMs + 1
		return time.Duration(randomDelayLowerBoundMs+rand.IntN(span)) * time.Millisecond
	}
	return time.Duration(timeDelay) * time.Second
}
