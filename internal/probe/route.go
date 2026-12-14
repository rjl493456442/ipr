package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var tunnelNames = regexp.MustCompile(`^((wg|tun|tap|ppp|tailscale|vpn|ipsec)([0-9._-].*)?|zt[0-9a-z]+)$`)

var tunnelKinds = []string{
	"erspan", "gre", "gretap", "ip6erspan", "ip6gre", "ip6gretap", "ip6tnl",
	"ipgre", "ipip", "l2tpeth", "loopback", "ovpn", "ovpn-dco", "ppp", "sit",
	"tap", "tun", "tunnel", "tunnel6", "vti", "vti6", "wireguard", "xfrm",
}

func (p *Probe) routeInterface(ctx context.Context, family int, address, port string) (string, error) {
	var routes []struct {
		Device string `json:"dev"`
		Type   string `json:"type"`
	}
	if err := p.ipJSON(ctx, "route lookup", &routes, "-"+strconv.Itoa(family), "route", "get", address, "ipproto", "tcp", "dport", port); err != nil {
		return "", err
	}
	if len(routes) != 1 || routes[0].Device == "" || (routes[0].Type != "" && routes[0].Type != "unicast") {
		return "", errors.New("no usable unicast route to provider")
	}
	iface := routes[0].Device
	var links []struct {
		Type string          `json:"link_type"`
		Info json.RawMessage `json:"linkinfo"`
	}
	if err := p.ipJSON(ctx, "interface lookup", &links, "-d", "link", "show", "dev", iface); err != nil {
		return "", err
	}
	if len(links) != 1 || links[0].Type == "" {
		return "", errors.New("kernel interface lookup returned no usable link metadata")
	}
	var info struct {
		Kind string `json:"info_kind"`
	}
	if len(links[0].Info) != 0 {
		if err := json.Unmarshal(links[0].Info, &info); err != nil || info.Kind == "" {
			return "", errors.New("kernel interface lookup returned invalid metadata")
		}
	}
	if slices.Contains(tunnelKinds, links[0].Type) || slices.Contains(tunnelKinds, info.Kind) || tunnelNames.MatchString(strings.ToLower(iface)) {
		return "", fmt.Errorf("route uses tunnel or loopback interface %q", iface)
	}
	return iface, nil
}

func (p *Probe) ipJSON(ctx context.Context, operation string, dst any, args ...string) error {
	output, err := p.runIP(ctx, append([]string{"-j"}, args...)...)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("automatic interface selection requires iproute2 ('ip')")
		}
		if ctx.Err() != nil {
			return fmt.Errorf("kernel %s: %w", operation, ctx.Err())
		}
		return fmt.Errorf("kernel %s failed", operation)
	}
	if err := json.Unmarshal(output, dst); err != nil {
		return fmt.Errorf("kernel %s returned invalid metadata", operation)
	}
	return nil
}
