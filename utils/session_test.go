package utils

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheManticoreProject/aclmonitor/config"
	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

func TestDirectoryRejectsPlainPasswordAuthentication(t *testing.T) {
	network := config.Network{}
	for _, password := range []string{"fixture-password", ""} {
		auth := config.Authentication{Password: password}
		_, err := PrepareDirectory(network, auth)
		if err == nil || !strings.Contains(err.Error(), "requires --use-ldaps or --use-kerberos") {
			t.Fatalf("expected a transport validation error, got %v", err)
		}
	}
}

func TestDirectoryRejectsUntrustedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	network := config.Network{
		DomainController: addr.IP.String(),
		LDAP:             config.LDAP{LDAPPort: addr.Port, UseLdaps: true, Timeout: 3 * time.Second},
	}
	auth := config.Authentication{Domain: "example.test", Username: "fixture", Password: "fixture-password"}
	session, err := PrepareDirectory(network, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	err = session.Connect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "certificate signed by unknown authority") {
		t.Fatalf("expected certificate validation to fail, got %v", err)
	}
}

func TestDirectoryClosesStalledSearch(t *testing.T) {
	for _, test := range []struct {
		name      string
		timeout   time.Duration
		cancel    bool
		wantError error
	}{
		{"deadline", 200 * time.Millisecond, false, context.DeadlineExceeded},
		{"interrupt", 3 * time.Second, true, context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			searchReceived := make(chan struct{})
			serverResult := make(chan error, 1)
			go func() { serverResult <- holdLDAPSearch(listener, searchReceived) }()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			network := config.Network{
				DomainController: "127.0.0.1",
				LDAP:             config.LDAP{LDAPPort: listener.Addr().(*net.TCPAddr).Port, Timeout: 3 * time.Second},
			}
			session, err := PrepareDirectory(network, config.Authentication{NoPass: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			session.network.LDAP.Timeout = test.timeout
			if test.cancel {
				go func() {
					select {
					case <-searchReceived:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			_, err = session.QueryWholeSubtreeWithControls("DC=example,DC=test", "(objectClass=*)", []string{"cn"}, nil)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("want %v, got %v", test.wantError, err)
			}
			if err := <-serverResult; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func holdLDAPSearch(listener *net.TCPListener, searchReceived chan<- struct{}) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	bind, err := ber.ReadPacket(conn)
	if err != nil {
		return err
	}
	// BindResponse with success, empty matched DN and empty diagnostic message.
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 1, nil, "Bind response")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "Success"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Diagnostic"))
	message := ber.NewSequence("LDAP message")
	message.AppendChild(bind.Children[0])
	message.AppendChild(response)
	if _, err := conn.Write(message.Bytes()); err != nil {
		return err
	}
	if _, err := ber.ReadPacket(conn); err != nil {
		return err
	}
	close(searchReceived)
	// Manticore can send an LDAP UnbindRequest before closing the socket.
	packet, err := ber.ReadPacket(conn)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("waiting for client to end the stalled search: %w", err)
	}
	if len(packet.Children) < 2 || packet.Children[1].ClassType != ber.ClassApplication ||
		packet.Children[1].Tag != goldap.ApplicationUnbindRequest {
		return errors.New("expected an LDAP UnbindRequest during shutdown")
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("waiting for client to close the stalled connection: %v", err)
	}
	return nil
}
