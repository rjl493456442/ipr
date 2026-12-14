package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"ip-reporter/internal/notify"
	"ip-reporter/internal/probe"
)

type Monitor struct {
	StateFile       string `json:"state_file"`
	IntervalSeconds int    `json:"interval_seconds"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	Families        []int  `json:"families"`
	NotifyOnFirst   bool   `json:"notify_on_first"`
	Interface       string `json:"interface"`
}

type Settings struct {
	Monitor   Monitor
	Providers map[int][]string
	Email     notify.SMTPConfig
}

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func Load(path string) (Settings, error) {
	var file struct {
		Monitor       Monitor             `json:"monitor"`
		Providers     map[string][]string `json:"providers"`
		Notifications struct {
			Email notify.SMTPConfig `json:"email"`
		} `json:"notifications"`
	}
	file.Monitor = Monitor{
		StateFile: "/var/lib/ip-reporter/state.json", IntervalSeconds: 60, TimeoutSeconds: 5, Families: []int{4},
	}
	file.Notifications.Email.TimeoutSeconds = 10
	source, err := os.Open(path)
	if err != nil {
		return Settings{}, err
	}
	defer source.Close()
	decoder := json.NewDecoder(source)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return Settings{}, fmt.Errorf("invalid JSON configuration: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return Settings{}, errors.New("expected a single JSON configuration object")
	}

	monitor := file.Monitor
	if monitor.StateFile == "" || filepath.Base(monitor.StateFile) == string(filepath.Separator) {
		return Settings{}, errors.New("monitor.state_file must point to a file")
	}
	if !filepath.IsAbs(monitor.StateFile) {
		monitor.StateFile = filepath.Join(filepath.Dir(path), monitor.StateFile)
	}
	const maxSeconds = int64((1<<63 - 1) / time.Second)
	if monitor.IntervalSeconds <= 0 || int64(monitor.IntervalSeconds) > maxSeconds ||
		monitor.TimeoutSeconds <= 0 || int64(monitor.TimeoutSeconds) > maxSeconds {
		return Settings{}, errors.New("monitor interval_seconds and timeout_seconds must be positive")
	}
	if len(monitor.Families) == 0 || len(monitor.Families) > 2 ||
		(len(monitor.Families) == 2 && monitor.Families[0] == monitor.Families[1]) {
		return Settings{}, errors.New("monitor.families must contain IPv4, IPv6 or both")
	}
	for _, family := range monitor.Families {
		if family != 4 && family != 6 {
			return Settings{}, errors.New("monitor.families accepts only 4 and 6")
		}
	}
	if monitor.Interface != "" && (!interfaceName.MatchString(monitor.Interface) || monitor.Interface == "." || monitor.Interface == "..") {
		return Settings{}, errors.New("monitor.interface must be a Linux interface name")
	}

	providers := probe.DefaultProviders()
	for key, endpoints := range file.Providers {
		family, ok := map[string]int{"ipv4": 4, "ipv6": 6}[key]
		if !ok || len(endpoints) == 0 {
			return Settings{}, errors.New("providers accepts nonempty ipv4 and ipv6 lists")
		}
		for _, endpoint := range endpoints {
			parsed, err := url.Parse(endpoint)
			if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
				return Settings{}, errors.New("provider URLs must use HTTPS without credentials or fragments")
			}
		}
		providers[family] = endpoints
	}
	return Settings{Monitor: monitor, Providers: providers, Email: file.Notifications.Email}, nil
}
