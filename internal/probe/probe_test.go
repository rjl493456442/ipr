package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDetectSkipsTunnelAndTriesDirectAddresses(t *testing.T) {
	p := New(map[int][]string{4: {"https://first.example", "https://second.example"}}, time.Second, "")
	p.resolve = func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family != "ip4" {
			t.Errorf("DNS request family = %q", family)
		}
		if host == "first.example" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.3")}, nil
	}
	var commands []string
	p.runIP = func(_ context.Context, args ...string) ([]byte, error) {
		commands = append(commands, strings.Join(args, " "))
		switch args[3] {
		case "get":
			if args[4] == "192.0.2.1" {
				return []byte(`[{"dev":"renamed"}]`), nil
			}
			return []byte(`[{"dev":"eth0"}]`), nil
		case "show":
			if args[5] == "renamed" {
				return []byte(`[{"link_type":"none","linkinfo":{"info_kind":"wireguard"}}]`), nil
			}
			return []byte(`[{"link_type":"ether"}]`), nil
		default:
			return nil, errors.New("unexpected command")
		}
	}
	attempts := make(chan string, 3)
	p.dial = func(_ context.Context, network, address, iface string) (net.Conn, error) {
		attempts <- network + " " + address + " " + iface
		return nil, errors.New("test network unreachable")
	}
	_, err := p.Detect(context.Background(), 4)
	if err == nil || !strings.Contains(err.Error(), `tunnel or loopback interface "renamed"`) || !strings.Contains(err.Error(), "second.example") {
		t.Fatalf("unexpected probe error: %v", err)
	}
	wantCommands := []string{
		"-j -4 route get 192.0.2.1 ipproto tcp dport 443",
		"-j -d link show dev renamed",
		"-j -4 route get 192.0.2.2 ipproto tcp dport 443",
		"-j -d link show dev eth0",
		"-j -4 route get 192.0.2.3 ipproto tcp dport 443",
		"-j -d link show dev eth0",
	}
	if !slices.Equal(commands, wantCommands) {
		t.Errorf("route commands = %q, want %q", commands, wantCommands)
	}
	close(attempts)
	var gotAttempts []string
	for attempt := range attempts {
		gotAttempts = append(gotAttempts, attempt)
	}
	wantAttempts := []string{"tcp4 192.0.2.2:443 eth0", "tcp4 192.0.2.3:443 eth0"}
	if !slices.Equal(gotAttempts, wantAttempts) {
		t.Errorf("dial attempts = %q, want %q", gotAttempts, wantAttempts)
	}
}

func TestDetectAbortsBeforeDialOnTunnelOrInvalidMetadata(t *testing.T) {
	for _, scenario := range []struct {
		name string
		dev  string
		link string
		want string
	}{
		{"renamed PPP link", "renamed", `[{"link_type":"ppp"}]`, "tunnel"},
		{"VPN interface name", "tailscale0", `[{"link_type":"none"}]`, "tunnel"},
		{"malformed link kind", "eth0", `[{"link_type":"ether","linkinfo":{"info_kind":[]}}]`, "invalid metadata"},
		{"malformed link info", "eth0", `[{"link_type":"ether","linkinfo":null}]`, "invalid metadata"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			p := New(map[int][]string{6: {"https://ip.example?token=private"}}, time.Second, "")
			p.resolve = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
			}
			p.runIP = func(_ context.Context, args ...string) ([]byte, error) {
				if args[3] == "get" {
					return []byte(`[{"dev":"` + scenario.dev + `"}]`), nil
				}
				return []byte(scenario.link), nil
			}
			p.dial = func(context.Context, string, string, string) (net.Conn, error) {
				t.Error("attempted connection through an unusable link")
				return nil, errors.New("unexpected dial")
			}
			_, err := p.Detect(context.Background(), 6)
			if err == nil || !strings.Contains(err.Error(), scenario.want) || strings.Contains(err.Error(), "token") {
				t.Fatalf("unexpected probe error: %v", err)
			}
		})
	}
}

func TestExplicitInterfaceUsesNumericDialAndOriginalTLSHostname(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
	p := New(map[int][]string{6: {"https://ip.example:8443/path?token=private"}}, time.Second, "ens3")
	p.resolve = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip6" || host != "ip.example" {
			t.Errorf("DNS request for %s %s", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
	}
	p.runIP = func(context.Context, ...string) ([]byte, error) {
		t.Error("explicit interface caused a route lookup")
		return nil, errors.New("unexpected route lookup")
	}
	sni := make(chan string, 1)
	p.dial = func(ctx context.Context, network, address, iface string) (net.Conn, error) {
		if network != "tcp6" || address != "[2001:db8::1]:8443" || iface != "ens3" {
			t.Errorf("dial network=%q address=%q interface=%q", network, address, iface)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("probe dial is missing its deadline")
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			connection := tls.Server(server, &tls.Config{
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					sni <- hello.ServerName
					return nil, errors.New("test server stops after reading SNI")
				},
			})
			_ = connection.HandshakeContext(ctx)
		}()
		return client, nil
	}
	_, err := p.Detect(context.Background(), 6)
	if err == nil || strings.Contains(err.Error(), "token") {
		t.Fatalf("expected a sanitized TLS failure, got %v", err)
	}
	select {
	case host := <-sni:
		if host != "ip.example" {
			t.Errorf("TLS SNI = %q, want ip.example", host)
		}
	default:
		t.Error("TLS client did not send SNI")
	}
}

func TestPublicAddress(t *testing.T) {
	for _, test := range []struct {
		body   string
		family int
		want   string
	}{
		{" 1.1.1.1\r\n", 4, "1.1.1.1"},
		{" 2001:4860:0000::8888\n", 6, "2001:4860::8888"},
		{"2001:1::2", 6, "2001:1::2"},
		{"10.8.0.2", 4, ""},
		{"100.64.1.1", 4, ""},
		{"192.0.2.1", 4, ""},
		{"224.1.1.1", 4, ""},
		{"240.0.0.1", 4, ""},
		{"2001:2::1", 6, ""},
		{"2001:db8::1", 6, ""},
		{"2002::1", 6, ""},
		{"3fff::1", 6, ""},
		{"::ffff:1.1.1.1", 6, ""},
		{"2001:4860::8888%eth0", 6, ""},
		{"ff02::1", 6, ""},
		{"1.1.1.1", 6, ""},
		{strings.Repeat("x", maxResponseBytes+1), 4, ""},
	} {
		got, err := publicAddress([]byte(test.body), test.family)
		if got != test.want || (err == nil) != (test.want != "") {
			t.Errorf("publicAddress(%q, IPv%d) = %q, %v, want %q", test.body, test.family, got, err, test.want)
		}
	}
}
