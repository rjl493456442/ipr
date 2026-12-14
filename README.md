# IP Reporter

IP Reporter checks a Linux server's public egress IP and sends an email when it changes. The default configuration checks IPv4 every 60 seconds. The first successful check establishes a baseline, and pending notifications are retried across restarts.

## Build and install

Build with Go 1.22 or later. Use `GOARCH=amd64` for an `x86_64` server or `GOARCH=arm64` for an `aarch64` server. The server needs Linux 5.7 or later, the `ip` command from `iproute2`, and system CA certificates.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ip-reporter ./cmd/ip-reporter
```

Copy the binary, `config.example.json`, and `deploy/` to the server. From that directory, install them with the following commands.

```bash
sudo install -d -m 0755 /usr/local/bin /etc/ip-reporter
sudo install -m 0755 ip-reporter /usr/local/bin/ip-reporter
sudo install -m 0644 config.example.json /etc/ip-reporter/config.json
sudo install -m 0600 deploy/ip-reporter.env.example /etc/ip-reporter/ip-reporter.env
sudo install -m 0644 deploy/ip-reporter.service /etc/systemd/system/ip-reporter.service
```

Edit `/etc/ip-reporter/config.json` with your SMTP host, account, sender, and recipients. Port 587 commonly uses `"security": "starttls"`, and port 465 commonly uses `"security": "ssl"`. Password authentication uses SMTP AUTH PLAIN over TLS. Set the password variable named by `password_env` in `/etc/ip-reporter/ip-reporter.env`, or omit `username` and `password_env` for an unauthenticated relay.

To test email on a fresh installation, set `monitor.notify_on_first` to `true` before starting the service and check your inbox and the journal. To test an existing installation, use an independent config that sets `monitor.notify_on_first` to `true` and points `monitor.state_file` to a fresh writable path. Load the SMTP password into the test process environment and run `/usr/local/bin/ip-reporter --config /path/to/test.json --once`.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ip-reporter.service
sudo journalctl -u ip-reporter.service -n 50
```

Run `sudo systemctl restart ip-reporter.service` after changing the config or password. Set `monitor.families` to `[4, 6]` to track IPv6 as well. Custom HTTPS providers can be listed in `providers.ipv4` and `providers.ipv6` and must return a plain-text IP address. [ipify docs](https://www.ipify.org/), [ident.me docs](https://api.ident.me/)

## VPN routing

The probe checks the outbound Linux route to each HTTPS provider. It skips recognized VPN and tunnel interfaces and binds the direct HTTPS connection to the selected interface. An incoming VPN session only matters if the provider's outbound route also uses a tunnel. When all probes for an IP family fail, the last known address stays in place. [Linux route lookup](https://man7.org/linux/man-pages/man8/ip-route.8.html)

If a VPN owns the default route, set `monitor.interface` to your physical uplink, such as `ens3`. Find its name with `ip -brief link`. The selected interface needs a working route to a provider. VPN kill switches, upstream VPNs, and policy-based VPNs without a visible tunnel interface can still affect the result.

## Development

Run `go test ./...`. To add a channel such as Telegram, implement `Send(context.Context, state.Change) error` from `internal/notify/notify.go`, add its settings in `internal/config/config.go`, and register the notifier in `cmd/ip-reporter/main.go`.
