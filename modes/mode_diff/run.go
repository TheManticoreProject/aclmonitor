package mode_diff

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/aclmonitor/acls"
)

// Run compares two readings taken by snapshot mode.
//
// Parameters:
//
//	beforeFile (string): The older snapshot file.
//	afterFile (string): The newer snapshot file.
//	ignoreInherited (bool): Skip changes to inherited ACEs.
//	onlyNotable (bool): Show only changes that affect control of an object or identity.
//	trustee (string): Show ACEs matching this trustee.
//	showSDDL (bool): Include the before and after SDDL in the report.
//
// Returns:
//
//	An error if either file could not be read.
func Run(beforeFile, afterFile string, ignoreInherited, onlyNotable bool, trustee string, showSDDL bool) error {
	before, err := acls.ReadSnapshot(beforeFile)
	if err != nil {
		return err
	}
	after, err := acls.ReadSnapshot(afterFile)
	if err != nil {
		return err
	}

	logger.Print(fmt.Sprintf("[>] Comparing \x1b[94m%s\x1b[0m (\x1b[93m%d\x1b[0m objects, taken %s) with \x1b[94m%s\x1b[0m (\x1b[93m%d\x1b[0m objects, taken %s).",
		acls.FormatText(beforeFile), len(before.Objects), before.TakenAt.Format("2006-01-02 15:04:05 UTC"),
		acls.FormatText(afterFile), len(after.Objects), after.TakenAt.Format("2006-01-02 15:04:05 UTC")))

	// An object that one reading never looked at is absent from it, and absent is
	// what a deleted object looks like. Saying so beats reporting the whole
	// difference in scope as objects disappearing and leaving the operator to work
	// out why.
	for _, difference := range acls.ScopeMismatch(before, after) {
		logger.Warn(fmt.Sprintf("The two readings do not cover the same ground: %s. Objects that only one of them read will be reported as appearing or disappearing.", difference))
	}

	beforeSnapshot, afterSnapshot := before.Snapshot(), after.Snapshot()
	resolver := acls.NewResolver(beforeSnapshot, after.Domain, nil, nil)
	resolver.UseIndex(afterSnapshot.Identities)

	diffOptions := acls.DiffOptions{
		IgnoreInherited: ignoreInherited,
		IncludeSACL:     before.Scope.IncludeSACL && after.Scope.IncludeSACL,
	}
	renderOptions := acls.RenderOptions{ShowSDDL: showSDDL}

	changes := acls.FilterChanges(acls.Diff(beforeSnapshot, afterSnapshot, diffOptions), acls.Reporting{OnlyNotable: onlyNotable, Trustee: trustee}, resolver)

	logger.Print(fmt.Sprintf("[>] Security descriptor changes (\x1b[93m%d\x1b[0m):", len(changes)))
	for _, change := range changes {
		acls.Render(change, resolver, renderOptions)
	}

	return nil
}
