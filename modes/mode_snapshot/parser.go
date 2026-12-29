// Package mode_snapshot reads the security descriptors of a domain once and writes
// them to a file, to be compared later with another reading.
package mode_snapshot

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/aclmonitor/cli"
	"github.com/TheManticoreProject/goopts/parser"
)

// SetupSubParser registers the snapshot mode and the argument groups it carries.
//
// Parameters:
//
//	ap (*parser.ArgumentsParser): The top-level parser to register the mode on.
func SetupSubParser(ap *parser.ArgumentsParser,
	debug, noColors *bool, logFile *string,
	domainController, dcHost *string, ldapPort, ldapTimeout *int, useLdaps, useKerberos, useSealing *bool,
	authDomain, authUsername *string, authNoPass *bool, authPassword, authHashes, authAESKey, ticketCCache, ticketKirbi *string,
	searchBase, ldapFilter *string, includeSACL *bool,
	outputFile *string,
) {
	subparser := ap.AddSubParser("snapshot", "Read the security descriptors of a domain once and write them to a file.")

	cli.RegisterConfigurationGroup(subparser, debug, noColors, logFile)
	cli.RegisterLDAPConnectionSettingsGroup(subparser, domainController, dcHost, ldapPort, ldapTimeout, useLdaps, useKerberos, useSealing)
	cli.RegisterAuthenticationGroup(subparser, authDomain, authUsername, authNoPass, authPassword, authHashes, authAESKey, ticketCCache, ticketKirbi)
	cli.RegisterScopeGroup(subparser, searchBase, ldapFilter, includeSACL)

	if group, err := subparser.NewArgumentGroup("Output"); err != nil {
		logger.Warn(fmt.Sprintf("Error creating ArgumentGroup: %s", err))
	} else {
		group.NewStringArgument(outputFile, "-o", "--outputfile", "", true, "File to write the reading to. It is gzipped when the name ends in .gz.")
	}
}
