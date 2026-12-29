// Package utils holds the helpers shared between the modes that talk to a domain
// controller: opening the session, and working out what to read.
package utils

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/Manticore/network/ldap"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
	"github.com/TheManticoreProject/aclmonitor/cli"
	"github.com/TheManticoreProject/aclmonitor/config"
	goldap "github.com/go-ldap/ldap/v3"
)

// DirectorySession bounds LDAP operations and owns the current connection.
// The modes use it sequentially, including when replacing a failed connection.
type DirectorySession struct {
	ctx     context.Context
	network config.Network
	creds   *credentials.Credentials
	session *ldap.Session
}

// PrepareDirectory resolves the bind credentials and validates the transport settings.
func PrepareDirectory(network config.Network, auth config.Authentication) (*DirectorySession, error) {
	if network.LDAP.Timeout <= 0 {
		network.LDAP.Timeout = config.DefaultLDAPTimeout
	}
	creds, err := credentials.NewCredentials(auth.Domain, auth.Username, auth.Password, auth.Hashes)
	if err != nil {
		return nil, fmt.Errorf("error creating credentials struct: %w", err)
	}

	if auth.AESKey != "" {
		if err := creds.SetAESKey(auth.AESKey); err != nil {
			return nil, fmt.Errorf("error setting AES key: %w", err)
		}
		if !network.LDAP.UseKerberos {
			logger.Debug("An AES key was supplied, enabling Kerberos authentication")
			network.LDAP.UseKerberos = true
		}
	}
	if auth.TicketCCache != "" {
		if err := creds.SetCCache(auth.TicketCCache); err != nil {
			return nil, fmt.Errorf("error setting ccache: %w", err)
		}
	}
	if auth.TicketKirbi != "" {
		if err := creds.SetKirbi(auth.TicketKirbi); err != nil {
			return nil, fmt.Errorf("error setting kirbi: %w", err)
		}
	}
	if (auth.TicketCCache != "" || auth.TicketKirbi != "") && !network.LDAP.UseKerberos {
		logger.Debug("A Kerberos ticket was supplied, enabling Kerberos authentication")
		network.LDAP.UseKerberos = true
	}

	passwordSelected := creds.GetPassword() != "" || (!auth.NoPass && !hasSecret(creds))
	if passwordSelected && !creds.CanPassTheHash() && !network.LDAP.UseLdaps && !network.LDAP.UseKerberos {
		return nil, fmt.Errorf("LDAP password authentication requires --use-ldaps or --use-kerberos")
	}
	if err := cli.ResolvePassword(auth.Domain, auth.Username, &creds.Password, auth.NoPass,
		auth.Hashes, auth.AESKey, auth.TicketCCache, auth.TicketKirbi); err != nil {
		return nil, err
	}
	if auth.NoPass && !hasSecret(creds) {
		logger.Warn("No secret was provided and --no-pass is set: the bind will be unauthenticated, which a domain controller will not let read a security descriptor.")
	}

	if network.LDAP.UseKerberos && network.LDAP.SPNHostname == "" && net.ParseIP(network.DomainController) != nil {
		logger.Warn(fmt.Sprintf("Kerberos was requested against the IP address %s: pass --dc-host with the FQDN of the domain controller, or the KDC will reject the service principal name.", network.DomainController))
	}

	return &DirectorySession{network: network, creds: creds}, nil
}

func newSession(network config.Network, creds *credentials.Credentials) (*ldap.Session, error) {
	ldapSession, err := ldap.NewSession(
		network.DomainController,
		network.LDAP.LDAPPort,
		creds,
		network.LDAP.UseLdaps,
		network.LDAP.UseKerberos,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating LDAP session: %w", err)
	}
	ldapSession.SetTLSSkipVerify(false)

	// A Kerberos bind to a domain controller named by IP needs the FQDN in the SPN.
	// Set before connecting; it is a no-op for the non-Kerberos and empty cases.
	if network.LDAP.UseKerberos && network.LDAP.SPNHostname != "" {
		ldapSession.SetKerberosSPNHostname(network.LDAP.SPNHostname)
	}

	// A domain controller that enforces LDAP signing rejects a Kerberos bind that
	// negotiates no security layer, which is what a current Windows Server does by
	// default. So a security layer is negotiated on plain LDAP, and not over LDAPS,
	// where the TLS channel already protects the connection and Active Directory
	// refuses a SASL layer stacked on top of it.
	if network.LDAP.UseKerberos && !network.LDAP.UseLdaps {
		if network.LDAP.UseSealing {
			ldapSession.SetGSSAPISealing()
		} else {
			ldapSession.SetGSSAPISigning()
		}
	}

	// Connect already names the server and the transport in its error, so it is
	// returned as-is rather than wrapped into the same sentence twice.
	connected, err := ldapSession.Connect()
	if err != nil {
		ldapSession.Close()
		return nil, err
	}
	if !connected {
		return nil, fmt.Errorf("error connecting to LDAP server")
	}

	return ldapSession, nil
}

// Connect starts the session under ctx after credential preparation.
func (session *DirectorySession) Connect(ctx context.Context) error {
	session.ctx = ctx
	announceConnection(session.network)
	if err := session.Reconnect(); err != nil {
		return err
	}
	announceIdentity(session.creds)
	return nil
}

// Reconnect replaces the session, preserving its authentication and TLS settings.
func (session *DirectorySession) Reconnect() error {
	session.Close()
	ctx, cancel := context.WithTimeout(session.ctx, session.network.LDAP.Timeout)
	defer cancel()

	conn, err := awaitLDAP(ctx, func() (*ldap.Session, error) {
		return newSession(session.network, session.creds)
	}, func(conn *ldap.Session) {
		if conn != nil {
			conn.Close()
		}
	})
	session.session = conn
	return err
}

// Close releases the current connection.
func (session *DirectorySession) Close() {
	if session.session != nil {
		session.session.Close()
		session.session = nil
	}
}

// QueryWholeSubtreeWithControls searches a subtree with the configured deadline.
func (session *DirectorySession) QueryWholeSubtreeWithControls(base, filter string, attributes []string, controls []goldap.Control) ([]*goldap.Entry, error) {
	return queryLDAP(session, func(conn *ldap.Session) ([]*goldap.Entry, error) {
		return conn.QueryWholeSubtreeWithControls(base, filter, attributes, controls)
	})
}

func queryLDAP[T any](session *DirectorySession, query func(*ldap.Session) (T, error)) (T, error) {
	var zero T
	conn := session.session
	if conn == nil {
		return zero, fmt.Errorf("LDAP session is disconnected")
	}
	ctx, cancel := context.WithTimeout(session.ctx, session.network.LDAP.Timeout)
	defer cancel()
	value, err := awaitLDAP(ctx, func() (T, error) { return query(conn) }, nil)
	if ctx.Err() != nil {
		// Interrupt the blocked search and ensure subsequent requests use a fresh connection.
		session.session = nil
		go conn.Close()
		return zero, ctx.Err()
	}
	return value, err
}

// awaitLDAP bounds calls to Manticore's synchronous LDAP API. A bind that completes
// after its deadline releases its connection instead of handing it to the caller.
func awaitLDAP[T any](ctx context.Context, request func() (T, error), discard func(T)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	type result struct {
		value T
		err   error
	}
	results := make(chan result)
	go func() {
		value, err := request()
		select {
		case results <- result{value, err}:
		case <-ctx.Done():
			if discard != nil {
				discard(value)
			}
		}
	}()

	select {
	case result := <-results:
		return result.value, result.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

// announceConnection prints the server and transport before connecting.
//
// Parameters:
//
//	network (config.Network): The LDAP connection settings.
func announceConnection(network config.Network) {
	scheme := "ldap"
	if network.LDAP.UseLdaps {
		scheme = "ldaps"
	}
	logger.Print(fmt.Sprintf("[>] Connecting to %s://%s:%d ...", scheme, network.DomainController, network.LDAP.LDAPPort))
}

// announceIdentity prints whether the bind authenticated or not.
//
// A bind with no secret succeeds against a domain controller as an anonymous one, so
// the message has to say which of the two happened rather than claim an
// authentication that did not take place.
//
// Parameters:
//
//	creds (*credentials.Credentials): The credentials the session was built with.
func announceIdentity(creds *credentials.Credentials) {
	if hasSecret(creds) {
		logger.Print(fmt.Sprintf("[+] Authenticated as \x1b[94m%s\\%s\x1b[0m.", creds.GetDomain(), creds.GetUsername()))
		return
	}
	logger.Print(fmt.Sprintf("[+] Bound without authentication as \x1b[94m%s\x1b[0m.", creds.GetUsername()))
}

// hasSecret reports whether the credentials carry anything to authenticate with.
//
// Parameters:
//
//	creds (*credentials.Credentials): The credentials the session was built with.
//
// Returns:
//
//	True when a secret was supplied, false otherwise.
func hasSecret(creds *credentials.Credentials) bool {
	return creds.GetPassword() != "" ||
		creds.CanPassTheHash() ||
		creds.CanUseAESKey() ||
		creds.CanUseCCache() ||
		creds.CanUseKirbi() ||
		creds.CanUseKeytab()
}

// ResolveSearchBases determines what to read: the search base the caller asked for,
// or every naming context the domain controller advertises.
//
// Parameters:
//
//	ldapSession (*DirectorySession): The connected LDAP session to query.
//	searchBase (string): The distinguished name to read, or empty for all naming contexts.
//
// Returns:
//
//	The distinguished names to read, or an error if the requested search base does not
//	exist or the naming contexts could not be read.
func ResolveSearchBases(ldapSession *DirectorySession, searchBase string) ([]string, error) {
	searchBase = strings.TrimSpace(searchBase)

	if searchBase == "" {
		namingContexts, err := queryLDAP(ldapSession, (*ldap.Session).GetAllNamingContexts)
		if err != nil {
			return nil, fmt.Errorf("error fetching the naming contexts: %w", err)
		}
		return namingContexts, nil
	}

	// A search base that does not exist yields an empty reading and a run that
	// silently reports nothing forever, so it is rejected up front.
	exists, err := queryLDAP(ldapSession, func(conn *ldap.Session) (bool, error) {
		return conn.DistinguishedNameExists(searchBase)
	})
	if err != nil {
		return nil, fmt.Errorf("error checking search base '%s': %w", searchBase, err)
	}
	if !exists {
		return nil, fmt.Errorf("search base '%s' does not exist", searchBase)
	}

	return []string{searchBase}, nil
}

// AnnounceSearchBases prints what the run is going to read.
//
// Parameters:
//
//	searchBases ([]string): The distinguished names to read.
func AnnounceSearchBases(searchBases []string) {
	logger.Print(fmt.Sprintf("[>] Search bases (\x1b[93m%d\x1b[0m):", len(searchBases)))
	for index, searchBase := range searchBases {
		branch := "  ├── "
		if index == len(searchBases)-1 {
			branch = "  └── "
		}
		logger.Plain.Print(fmt.Sprintf("%s\x1b[94m%s\x1b[0m", branch, searchBase))
	}
}
