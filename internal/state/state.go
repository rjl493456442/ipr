// Package state stores the last observations and pending notifications together.
package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type Change struct {
	Family     int       `json:"family"`
	Previous   *string   `json:"previous"`
	Current    string    `json:"current"`
	ObservedAt time.Time `json:"observed_at"`
	EventID    string    `json:"event_id"`
}

type Pending struct {
	Change
	Channels []string `json:"channels"`
}

func (p *Pending) UnmarshalJSON(contents []byte) error {
	var fields struct {
		Previous json.RawMessage `json:"previous"`
	}
	if err := json.Unmarshal(contents, &fields); err != nil {
		return err
	}
	if fields.Previous == nil {
		return errors.New("pending notification is missing its previous address field")
	}
	type pendingData Pending
	return json.Unmarshal(contents, (*pendingData)(p))
}

type document struct {
	Version   int               `json:"version"`
	Addresses map[string]string `json:"addresses"`
	Outbox    []Pending         `json:"outbox"`
}

// Store holds an exclusive process lock until Close is called.
type Store struct {
	mu   sync.Mutex
	path string
	lock *os.File
	data document
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("state path is empty")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve state path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}

	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("state is already in use: %s", path)
		}
		return nil, fmt.Errorf("acquire state lock %q: %w", path, err)
	}

	data, err := load(path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	return &Store{path: path, lock: lock, data: data}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	lock := s.lock
	s.lock = nil
	return lock.Close()
}

// Observe records each address transition and queues its notifications in one write.
func (s *Store) Observe(family int, current string, notifyOnFirst bool, now time.Time, channels []string) (*Change, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil, errors.New("state store is closed")
	}
	current, err := normalizeAddress(family, current)
	if err != nil {
		return nil, err
	}
	if err := validateChannels(channels); err != nil {
		return nil, err
	}

	key := strconv.Itoa(family)
	previous, observed := s.data.Addresses[key]
	if observed && previous == current {
		return nil, nil
	}

	updated := s.data
	updated.Addresses = maps.Clone(s.data.Addresses)
	updated.Addresses[key] = current
	var change *Change
	if observed || notifyOnFirst {
		if now.IsZero() {
			return nil, errors.New("observation time is missing")
		}
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return nil, fmt.Errorf("generate notification ID: %w", err)
		}
		change = &Change{Family: family, Current: current, ObservedAt: now.UTC(), EventID: hex.EncodeToString(id)}
		if observed {
			change.Previous = &previous
		}
		if len(channels) > 0 {
			updated.Outbox = append(updated.Outbox, Pending{Change: cloneChange(*change), Channels: slices.Clone(channels)})
		}
	}
	if err := s.save(updated); err != nil {
		return nil, err
	}
	return change, nil
}

// Pending returns an independent snapshot in observation order.
func (s *Store) Pending() []Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := make([]Pending, len(s.data.Outbox))
	for i, entry := range s.data.Outbox {
		pending[i] = Pending{Change: cloneChange(entry.Change), Channels: slices.Clone(entry.Channels)}
	}
	return pending
}

func cloneChange(change Change) Change {
	if change.Previous != nil {
		previous := *change.Previous
		change.Previous = &previous
	}
	return change
}

func (s *Store) MarkDelivered(eventID, channel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return errors.New("state store is closed")
	}
	for i, entry := range s.data.Outbox {
		if entry.EventID != eventID {
			continue
		}
		index := slices.Index(entry.Channels, channel)
		if index < 0 {
			break
		}

		updated := s.data
		updated.Outbox = slices.Clone(updated.Outbox)
		if len(entry.Channels) == 1 {
			updated.Outbox = slices.Delete(updated.Outbox, i, i+1)
		} else {
			updated.Outbox[i].Channels = slices.Delete(slices.Clone(entry.Channels), index, index+1)
		}
		return s.save(updated)
	}
	return errors.New("pending notification delivery was not found")
}

func load(path string) (document, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return document{Version: 1, Addresses: map[string]string{}, Outbox: []Pending{}}, nil
	}
	if err != nil {
		return document{}, fmt.Errorf("read state file: %w", err)
	}

	var data document
	if err := json.Unmarshal(contents, &data); err != nil {
		return document{}, fmt.Errorf("invalid state file %q", path)
	}
	if err := data.validate(); err != nil {
		return document{}, fmt.Errorf("invalid state file %q: %w", path, err)
	}
	return data, nil
}

func (data *document) validate() error {
	if data.Version != 1 || data.Addresses == nil || data.Outbox == nil {
		return errors.New("unsupported state format")
	}
	for key, address := range data.Addresses {
		if key != "4" && key != "6" {
			return errors.New("invalid IP address family")
		}
		family, _ := strconv.Atoi(key)
		value, err := normalizeAddress(family, address)
		if err != nil {
			return err
		}
		data.Addresses[key] = value
	}

	ids := make(map[string]bool)
	for i := range data.Outbox {
		entry := &data.Outbox[i]
		_, offset := entry.ObservedAt.Zone()
		_, observed := data.Addresses[strconv.Itoa(entry.Family)]
		if entry.EventID == "" || ids[entry.EventID] || !observed || entry.ObservedAt.IsZero() || offset != 0 || len(entry.Channels) == 0 {
			return errors.New("invalid pending notification")
		}
		ids[entry.EventID] = true
		entry.ObservedAt = entry.ObservedAt.UTC()
		if err := validateChannels(entry.Channels); err != nil {
			return err
		}
		current, err := normalizeAddress(entry.Family, entry.Current)
		if err != nil {
			return err
		}
		entry.Current = current
		if entry.Previous != nil {
			previous, err := normalizeAddress(entry.Family, *entry.Previous)
			if err != nil {
				return err
			}
			if current == previous {
				return errors.New("pending notification has no address change")
			}
			entry.Previous = &previous
		}
	}
	return nil
}

func normalizeAddress(family int, value string) (string, error) {
	if family != 4 && family != 6 {
		return "", errors.New("invalid IP address family")
	}
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" || (family == 4 && !address.Is4()) || (family == 6 && !address.Is6()) {
		return "", fmt.Errorf("invalid IPv%d address", family)
	}
	return address.String(), nil
}

func validateChannels(channels []string) error {
	seen := make(map[string]bool, len(channels))
	for _, channel := range channels {
		if channel == "" || seen[channel] {
			return errors.New("invalid notification channels")
		}
		seen[channel] = true
	}
	return nil
}

func (s *Store) save(data document) error {
	if err := writeState(s.path, data); err != nil {
		return fmt.Errorf("save state file %q: %w", s.path, err)
	}
	s.data = data
	return nil
}

func writeState(path string, data document) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".ip-reporter-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	defer temporary.Close()

	encoder := json.NewEncoder(temporary)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(data); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return err
	}

	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
