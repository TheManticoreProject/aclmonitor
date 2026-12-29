// Package config holds the connection settings shared by the LDAP modes.
package config

import "time"

// DefaultLDAPTimeout bounds each bind and search unless the operator overrides it.
const DefaultLDAPTimeout = 2 * time.Minute

// LDAP holds the LDAP transport and bind options.
type LDAP struct {
	UseLdaps    bool
	UseKerberos bool
	// UseSealing requests the GSSAPI confidentiality layer for a Kerberos bind
	// instead of the integrity layer that is negotiated by default.
	UseSealing bool
	LDAPPort   int
	// Timeout bounds a bind or search, including all pages of that search.
	Timeout time.Duration
	// SPNHostname overrides the hostname used to build the Kerberos ldap SPN when
	// the domain controller is reached by IP. Empty means use the connection host.
	SPNHostname string
}

// Network holds the domain controller address and LDAP options.
type Network struct {
	LDAP             LDAP
	DomainController string
}

// Authentication holds the identity and optional secret used for the bind.
type Authentication struct {
	Domain       string
	Username     string
	NoPass       bool
	Password     string
	Hashes       string
	AESKey       string
	TicketCCache string
	TicketKirbi  string
}
