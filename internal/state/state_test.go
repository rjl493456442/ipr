package state

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var observedAt = time.Date(2026, time.December, 14, 8, 30, 0, 0, time.UTC)

func openStore(t *testing.T, path string) *Store {
	t.Helper()
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, store) })
	return store
}

func closeStore(t *testing.T, store *Store) {
	t.Helper()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func observe(t *testing.T, store *Store, family int, address string, notifyOnFirst bool) *Change {
	t.Helper()
	change, err := store.Observe(family, address, notifyOnFirst, observedAt, []string{"email", "telegram"})
	if err != nil {
		t.Fatal(err)
	}
	return change
}

func TestFirstObservationsByFamily(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "state.json")
	store := openStore(t, path)
	if change := observe(t, store, 4, "8.8.8.8", false); change != nil {
		t.Fatalf("first IPv4 observation queued a notification: %+v", change)
	}
	first := observe(t, store, 6, "2606:4700:4700::1111", true)
	if first == nil || first.Previous != nil || first.Family != 6 {
		t.Fatalf("expected a first IPv6 notification, got %+v", first)
	}
	closeStore(t, store)

	store = openStore(t, path)
	if change := observe(t, store, 6, "2606:4700:4700:0:0:0:0:1111", true); change != nil {
		t.Fatalf("equivalent IPv6 address queued a notification: %+v", change)
	}
	if pending := store.Pending(); len(pending) != 1 || pending[0].EventID != first.EventID {
		t.Fatalf("first notification did not survive a restart: %+v", pending)
	}
}

func TestPythonStateAndPartialDeliverySurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	const pythonState = `{
  "version": 1,
  "addresses": {"4": "1.1.1.1"},
  "outbox": [{
    "family": 4, "previous": "8.8.8.8", "current": "1.1.1.1",
    "observed_at": "2026-12-14T08:30:00+00:00", "event_id": "legacy",
    "channels": ["email", "telegram"]
  }]
}`
	if err := os.WriteFile(path, []byte(pythonState), 0o600); err != nil {
		t.Fatal(err)
	}

	store := openStore(t, path)
	reverted := observe(t, store, 4, "8.8.8.8", false)
	if reverted == nil || reverted.Previous == nil || *reverted.Previous != "1.1.1.1" {
		t.Fatalf("old address was not loaded from Python state: %+v", reverted)
	}
	if err := store.MarkDelivered("legacy", "email"); err != nil {
		t.Fatal(err)
	}
	closeStore(t, store)

	store = openStore(t, path)
	pending := store.Pending()
	if len(pending) != 2 || pending[0].EventID != "legacy" || pending[1].EventID != reverted.EventID {
		t.Fatalf("pending changes lost observation order: %+v", pending)
	}
	if !pending[0].ObservedAt.Equal(observedAt) || !reflect.DeepEqual(pending[0].Channels, []string{"telegram"}) {
		t.Fatalf("expected only the unacknowledged channel to remain: %+v", pending[0])
	}
	if err := store.MarkDelivered("legacy", "telegram"); err != nil {
		t.Fatal(err)
	}
	if got := store.Pending(); len(got) != 1 || got[0].EventID != reverted.EventID {
		t.Fatalf("completed notification remains in outbox: %+v", got)
	}
}

func TestStateLockAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := openStore(t, path)
	if another, err := Open(path); err == nil {
		closeStore(t, another)
		t.Fatal("second process lock acquisition succeeded")
	} else if !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("expected a lock error, got %v", err)
	}
	closeStore(t, store)

	const malformed = `{"version":1,"addresses":{"4":"::1"},"outbox":[]}`
	if err := os.WriteFile(path, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}
	if another, err := Open(path); err == nil {
		closeStore(t, another)
		t.Fatal("corrupt state was accepted")
	} else if !strings.Contains(err.Error(), "invalid state") {
		t.Fatalf("expected a state validation error, got %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != malformed {
		t.Fatalf("corrupt state was overwritten, read %q with error %v", contents, err)
	}
}

func TestFailedRenameDoesNotAdvanceBaselineOrOutbox(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := openStore(t, path)
	first := observe(t, store, 4, "8.8.8.8", true)
	backup := path + ".backup"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Observe(4, "1.1.1.1", false, observedAt, []string{"email"}); err == nil {
		t.Fatal("state save replaced a directory")
	}
	if pending := store.Pending(); len(pending) != 1 || pending[0].EventID != first.EventID {
		t.Fatalf("failed save changed the in-memory outbox: %+v", pending)
	}
	closeStore(t, store)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}

	store = openStore(t, path)
	if pending := store.Pending(); len(pending) != 1 || pending[0].EventID != first.EventID {
		t.Fatalf("failed save changed the on-disk outbox: %+v", pending)
	}
	change := observe(t, store, 4, "1.1.1.1", false)
	if change == nil || change.Previous == nil || *change.Previous != "8.8.8.8" {
		t.Fatalf("failed save advanced the baseline: %+v", change)
	}
}
