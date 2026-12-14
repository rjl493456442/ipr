package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"ip-reporter/internal/config"
	"ip-reporter/internal/notify"
	"ip-reporter/internal/state"
)

type sendFunc func(context.Context, state.Change) error

func (send sendFunc) Send(ctx context.Context, change state.Change) error {
	return send(ctx, change)
}

func TestCheckPreservesBaselineAndRetriesMail(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.json")
	var sent []state.Change
	notifiers := map[string]notify.Notifier{"email": sendFunc(func(_ context.Context, change state.Change) error {
		sent = append(sent, change)
		if len(sent) == 1 {
			return errors.New("SMTP temporarily unreachable")
		}
		return nil
	})}
	steps := []struct {
		address string
		failure error
		ok      bool
		sends   int
	}{
		{address: "8.8.8.8", ok: true},
		{failure: errors.New("VPN tunnel detected")},
		{address: "8.8.8.8", ok: true},
		{address: "8.8.4.4", sends: 1},
		{failure: errors.New("VPN tunnel detected"), sends: 2},
		{address: "8.8.4.4", ok: true, sends: 2},
	}
	for i, step := range steps {
		store, err := state.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		detect := func(context.Context, int) (string, error) { return step.address, step.failure }
		ok, err := check(ctx, config.Monitor{Families: []int{4}}, detect, store, notifiers, true)
		store.Close()
		if err != nil || ok != step.ok || len(sent) != step.sends {
			t.Fatalf("step %d: ok=%t, deliveries=%d, error=%v", i, ok, len(sent), err)
		}
	}
	first, second := sent[0], sent[1]
	if first.Previous == nil || *first.Previous != "8.8.8.8" || first.Current != "8.8.4.4" || first.EventID != second.EventID {
		t.Fatalf("unexpected change or retry: %+v %+v", first, second)
	}
}
