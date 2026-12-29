package acls

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

type snapshotDirectory map[string][]*ldap.Entry

func (directory snapshotDirectory) QueryWholeSubtreeWithControls(base, _ string, _ []string, _ []ldap.Control) ([]*ldap.Entry, error) {
	return directory[base], nil
}

func TestSnapshotUnreadableDescriptors(t *testing.T) {
	unreadable := ldap.NewEntry("CN=Hidden", nil)
	readable := ldap.NewEntry("CN=Readable", map[string][]string{
		attributeSecurityDescriptor: {string(descriptorBytes(t, "O:BAG:BAD:(A;;RP;;;WD)"))},
	})
	directory := snapshotDirectory{
		"first":  {unreadable, readable},
		"second": {unreadable},
		"hidden": {unreadable},
	}
	snapshot, err := TakeSnapshot(directory, Scope{SearchBases: []string{"first", "second"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Objects) != 1 || snapshot.UnreadableDescriptors != 1 {
		t.Fatalf("got %d readable and %d unreadable descriptors", len(snapshot.Objects), snapshot.UnreadableDescriptors)
	}

	if _, err := TakeSnapshot(directory, Scope{SearchBases: []string{"hidden"}, IncludeSACL: true}, false); !errors.Is(err, ErrNoReadableDescriptors) {
		t.Fatalf("expected ErrNoReadableDescriptors, got %v", err)
	}

	empty, err := TakeSnapshot(directory, Scope{SearchBases: []string{"empty"}}, false)
	if err != nil || len(empty.Objects) != 0 || empty.UnreadableDescriptors != 0 {
		t.Fatalf("a search with no matching entries must succeed, got %+v, %v", empty, err)
	}
}
