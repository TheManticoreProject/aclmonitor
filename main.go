package main

import (
	"fmt"
	"os"
	"time"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/aclmonitor/cli"
	"github.com/TheManticoreProject/aclmonitor/config"
	"github.com/TheManticoreProject/aclmonitor/modes/mode_diff"
	"github.com/TheManticoreProject/aclmonitor/modes/mode_monitor"
	"github.com/TheManticoreProject/aclmonitor/modes/mode_snapshot"
	"github.com/TheManticoreProject/goopts/parser"
)

// VERSION is shown in the banner and recorded in snapshot files.
const VERSION = "1.0.0"

var (
	mode string

	// Configuration
	debug    bool
	noColors bool
	logFile  string

	// LDAP Connection Settings
	domainController string
	dcHost           string
	ldapPort         int
	ldapTimeout      int
	useLdaps         bool
	useKerberos      bool
	useSealing       bool

	// Authentication
	authDomain   string
	authUsername string
	authNoPass   bool
	authPassword string
	authHashes   string
	authAESKey   string
	ticketCCache string
	ticketKirbi  string

	// Scope
	searchBase  string
	ldapFilter  string
	includeSACL bool

	// Query delay
	timeDelay      int
	randomizeDelay bool

	// Reporting
	ignoreInherited bool
	onlyNotable     bool
	trustee         string
	showSDDL        bool

	// Files
	outputFile string
	beforeFile string
	afterFile  string
)

func parseArgs() {
	ap := parser.ArgumentsParser{
		Banner: fmt.Sprintf("manticore-aclmonitor - by Remi GASCOU (Podalirius) @ TheManticoreProject - v%s", VERSION),
	}
	ap.SetOptShowBannerOnHelp(true)
	ap.SetOptShowBannerOnRun(true)
	ap.SetupSubParsing("mode", &mode, true)

	mode_monitor.SetupSubParser(&ap, &debug, &noColors, &logFile,
		&domainController, &dcHost, &ldapPort, &ldapTimeout, &useLdaps, &useKerberos, &useSealing,
		&authDomain, &authUsername, &authNoPass, &authPassword, &authHashes, &authAESKey, &ticketCCache, &ticketKirbi,
		&searchBase, &ldapFilter, &includeSACL, &timeDelay, &randomizeDelay, &ignoreInherited, &onlyNotable, &trustee, &showSDDL)
	mode_snapshot.SetupSubParser(&ap, &debug, &noColors, &logFile,
		&domainController, &dcHost, &ldapPort, &ldapTimeout, &useLdaps, &useKerberos, &useSealing,
		&authDomain, &authUsername, &authNoPass, &authPassword, &authHashes, &authAESKey, &ticketCCache, &ticketKirbi,
		&searchBase, &ldapFilter, &includeSACL, &outputFile)
	mode_diff.SetupSubParser(&ap, &debug, &noColors, &logFile, &beforeFile, &afterFile, &ignoreInherited, &onlyNotable, &trustee, &showSDDL)

	ap.Parse()

	if useLdaps && !ap.ArgumentIsPresent("--ldap-port") {
		ldapPort = 636
	}
}

func main() {
	parseArgs()
	os.Exit(run())
}

func run() int {
	if err := cli.ConfigureLogging(debug, noColors, logFile); err != nil {
		logger.Warn(err.Error())
		return 1
	}
	if logFile != "" {
		defer logger.CloseLogFile()
	}

	timeout := time.Duration(ldapTimeout) * time.Second
	if mode != "diff" && (timeout <= 0 || timeout/time.Second != time.Duration(ldapTimeout)) {
		logger.Warn("--ldap-timeout must be a positive number of seconds representable as a duration.")
		return 1
	}

	network := config.Network{
		DomainController: domainController,
		LDAP: config.LDAP{
			UseLdaps:    useLdaps,
			UseKerberos: useKerberos,
			UseSealing:  useSealing,
			LDAPPort:    ldapPort,
			Timeout:     timeout,
			SPNHostname: dcHost,
		},
	}
	auth := config.Authentication{
		Domain:       authDomain,
		Username:     authUsername,
		NoPass:       authNoPass,
		Password:     authPassword,
		Hashes:       authHashes,
		AESKey:       authAESKey,
		TicketCCache: ticketCCache,
		TicketKirbi:  ticketKirbi,
	}

	var err error
	switch mode {
	case "monitor":
		err = mode_monitor.Run(network, auth, searchBase, ldapFilter, includeSACL,
			timeDelay, randomizeDelay, ignoreInherited, onlyNotable, trustee, showSDDL, debug)
	case "snapshot":
		err = mode_snapshot.Run(network, auth, searchBase, ldapFilter, includeSACL, outputFile, VERSION, debug)
	case "diff":
		err = mode_diff.Run(beforeFile, afterFile, ignoreInherited, onlyNotable, trustee, showSDDL)
	default:
		logger.Warn(fmt.Sprintf("Invalid mode '%s'.", mode))
		return 1
	}
	if err != nil {
		logger.Warn(fmt.Sprintf("Error in %s mode: %s", mode, err))
		return 1
	}

	logger.Print("Done.")
	return 0
}
