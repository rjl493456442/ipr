package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ip-reporter/internal/config"
	"ip-reporter/internal/notify"
	"ip-reporter/internal/probe"
	"ip-reporter/internal/state"
)

func main() {
	log.SetFlags(0)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string) int {
	var (
		flags = flag.NewFlagSet("ip-reporter", flag.ContinueOnError)
		path  = flags.String("config", "/etc/ip-reporter/config.json", "JSON configuration file")
		once  = flags.Bool("once", false, "check once and attempt queued deliveries")
	)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return 2
	}
	settings, err := config.Load(*path)
	if err != nil {
		log.Printf("Configuration error: %v", err)
		return 2
	}
	email, err := notify.NewSMTP(settings.Email)
	if err != nil {
		log.Printf("Configuration error: %v", err)
		return 2
	}
	store, err := state.Open(settings.Monitor.StateFile)
	if err != nil {
		log.Printf("State error: %v", err)
		return 1
	}
	defer store.Close()

	monitor := settings.Monitor
	publicIP := probe.New(settings.Providers, time.Duration(monitor.TimeoutSeconds)*time.Second, monitor.Interface)
	notifiers := map[string]notify.Notifier{"email": email}
	if !*once {
		log.Printf("Monitoring IP families %v every %ds", monitor.Families, monitor.IntervalSeconds)
	}
	for ctx.Err() == nil {
		ok, err := check(ctx, monitor, publicIP.Detect, store, notifiers, *once)
		if err != nil {
			log.Printf("State error: %v", err)
			return 1
		}
		if *once {
			if !ok {
				return 1
			}
			return 0
		}
		timer := time.NewTimer(time.Duration(monitor.IntervalSeconds) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return 0
}

func check(ctx context.Context, monitor config.Monitor, detect func(context.Context, int) (string, error), store *state.Store, notifiers map[string]notify.Notifier, once bool) (bool, error) {
	ok := true
	channels := make([]string, 0, len(notifiers))
	for channel := range notifiers {
		channels = append(channels, channel)
	}
	for _, family := range monitor.Families {
		if ctx.Err() != nil {
			return false, nil
		}
		address, err := detect(ctx, family)
		if err != nil {
			log.Printf("IPv%d check skipped: %v", family, err)
			ok = false
			continue
		}
		change, err := store.Observe(family, address, monitor.NotifyOnFirst, time.Now().UTC(), channels)
		if err != nil {
			return false, err
		}
		if change != nil && change.Previous != nil {
			log.Printf("IPv%d changed: %s -> %s", family, *change.Previous, address)
		} else if once || change != nil {
			log.Printf("IPv%d public address: %s", family, address)
		}
	}
	failed := make(map[string]bool)
	for _, pending := range store.Pending() {
		for _, channel := range pending.Channels {
			if ctx.Err() != nil {
				return false, nil
			}
			if failed[channel] {
				continue
			}
			notifier, exists := notifiers[channel]
			if !exists {
				log.Printf("Notification channel %s is unavailable; leaving events queued", channel)
				failed[channel] = true
				continue
			}
			if err := notifier.Send(ctx, pending.Change); err != nil {
				log.Printf("%s delivery failed; will retry: %v", channel, err)
				failed[channel] = true
				continue
			}
			if err := store.MarkDelivered(pending.EventID, channel); err != nil {
				return false, err
			}
			log.Printf("Sent %s notification for IPv%d: %s", channel, pending.Family, pending.Current)
		}
	}
	return ok && len(failed) == 0, nil
}
