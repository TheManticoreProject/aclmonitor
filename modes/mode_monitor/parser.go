// Package mode_monitor watches the security descriptors of a domain and reports what
// changes in them, until the process is interrupted.
package mode_monitor

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/aclmonitor/cli"
	"github.com/TheManticoreProject/goopts/parser"
)

// SetupSubParser registers the monitor mode and the argument groups it carries.
//
// Parameters:
//
//	ap (*parser.ArgumentsParser): The top-level parser to register the mode on.
func SetupSubParser(ap *parser.ArgumentsParser,
	debug, noColors *bool, logFile *string,
	domainController, dcHost *string, ldapPort, ldapTimeout *int, useLdaps, useKerberos, useSealing *bool,
	authDomain, authUsername *string, authNoPass *bool, authPassword, authHashes, authAESKey, ticketCCache, ticketKirbi *string,
	searchBase, ldapFilter *string, includeSACL *bool,
	timeDelay *int, randomizeDelay *bool,
	ignoreInherited, onlyNotable *bool, trustee *string, showSDDL *bool,
) {
	subparser := ap.AddSubParser("monitor", "Watch the security descriptors of a domain and report every change as it happens.")

	cli.RegisterConfigurationGroup(subparser, debug, noColors, logFile)
	cli.RegisterLDAPConnectionSettingsGroup(subparser, domainController, dcHost, ldapPort, ldapTimeout, useLdaps, useKerberos, useSealing)
	cli.RegisterAuthenticationGroup(subparser, authDomain, authUsername, authNoPass, authPassword, authHashes, authAESKey, ticketCCache, ticketKirbi)
	cli.RegisterScopeGroup(subparser, searchBase, ldapFilter, includeSACL)

	// A fixed delay and a randomized one are two answers to the same question, and
	// the randomized one wins when both are set. Making them exclusive says so up
	// front, instead of silently reading every 1 to 5 seconds for a caller who asked
	// for one reading a minute.
	if group, err := subparser.NewNotRequiredMutuallyExclusiveArgumentGroup("Query delay"); err != nil {
		logger.Warn(fmt.Sprintf("Error creating ArgumentGroup: %s", err))
	} else {
		group.NewIntArgument(timeDelay, "-t", "--time-delay", 1, false, "Delay between two readings, in seconds.")
		group.NewBoolArgument(randomizeDelay, "-r", "--randomize-delay", false, "Randomize the delay between two readings, between 1 and 5 seconds.")
	}

	cli.RegisterReportingGroup(subparser, ignoreInherited, onlyNotable, trustee, showSDDL)
}
