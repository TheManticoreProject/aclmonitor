package mode_snapshot

import (
	"context"
	"fmt"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/aclmonitor/acls"
	"github.com/TheManticoreProject/aclmonitor/config"
	"github.com/TheManticoreProject/aclmonitor/utils"
)

// Run reads the security descriptors of the domain once and writes them to a file.
//
// The file holds the identity index alongside the descriptors, so that a later diff
// can name the trustees of an ACE with no domain controller in reach, and the scope
// the reading was taken with, so that a diff can say when the two files it was handed
// do not cover the same ground.
//
// Parameters:
//
//	network (config.Network): The domain controller address and LDAP options.
//	auth (config.Authentication): The bind identity and optional secret.
//	searchBase (string): The base DN, or empty to read every naming context.
//	ldapFilter (string): The LDAP search filter.
//	includeSACL (bool): Request the SACL alongside the DACL.
//	outputFile (string): The destination for the snapshot.
//	version (string): The tool version recorded in the snapshot.
//	debug (bool): Enable diagnostic output.
//
// Returns:
//
//	An error if connecting to the domain controller, reading from it, or writing the
//	file failed.
func Run(network config.Network, auth config.Authentication, searchBase, ldapFilter string, includeSACL bool, outputFile, version string, debug bool) error {
	ldapSession, err := utils.PrepareDirectory(network, auth)
	if err != nil {
		return err
	}
	if err := ldapSession.Connect(context.Background()); err != nil {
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
		logger.Print("[>] The SACL is included in the reading, which needs SeSecurityPrivilege on the domain controller.")
	}

	snapshot, err := acls.TakeSnapshot(ldapSession, scope, debug)
	if err != nil {
		return err
	}
	snapshot.WarnUnreadable()
	logger.Print(fmt.Sprintf("[>] Security descriptors read: \x1b[93m%d\x1b[0m.", len(snapshot.Objects)))

	stored := &acls.StoredSnapshot{
		Version:          version,
		Domain:           auth.Domain,
		DomainController: network.DomainController,
		Scope:            scope,
		Identities:       snapshot.Identities,
		Objects:          snapshot.Objects,
	}

	if err := acls.WriteSnapshot(outputFile, stored); err != nil {
		return err
	}

	logger.Print(fmt.Sprintf("[+] Reading written to \x1b[94m%s\x1b[0m.", acls.FormatText(outputFile)))
	return nil
}
