package probe

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var nonPublicV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var (
	ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")
	nonPublicV6       = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3ffe::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
	// Globally reachable allocations within the IETF special-purpose block.
	ipv6GlobalExceptions = []netip.Prefix{
		netip.MustParsePrefix("2001:1::1/128"),
		netip.MustParsePrefix("2001:1::2/128"),
		netip.MustParsePrefix("2001:1::3/128"),
		netip.MustParsePrefix("2001:3::/32"),
		netip.MustParsePrefix("2001:4:112::/48"),
		netip.MustParsePrefix("2001:20::/28"),
		netip.MustParsePrefix("2001:30::/28"),
	}
)

func matchesFamily(address netip.Addr, family int) bool {
	return family == 4 && address.Is4() || family == 6 && address.Is6() && !address.Is4In6()
}

func publicAddress(body []byte, family int) (string, error) {
	if len(body) > maxResponseBytes {
		return "", errors.New("provider response was too large")
	}
	address, err := netip.ParseAddr(strings.Trim(string(body), " \t\r\n"))
	if err != nil {
		return "", errors.New("provider did not return an IP address")
	}
	if !matchesFamily(address, family) {
		return "", fmt.Errorf("provider did not return IPv%d", family)
	}
	if !isPublic(address) {
		return "", errors.New("provider did not return a public address")
	}
	return address.String(), nil
}

func isPublic(address netip.Addr) bool {
	if address.Zone() != "" || !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	excluded := nonPublicV4
	if address.Is6() {
		if !ipv6GlobalUnicast.Contains(address) {
			return false
		}
		for _, prefix := range ipv6GlobalExceptions {
			if prefix.Contains(address) {
				return true
			}
		}
		excluded = nonPublicV6
	} else if address == netip.AddrFrom4([4]byte{192, 0, 0, 9}) || address == netip.AddrFrom4([4]byte{192, 0, 0, 10}) {
		// The PCP and TURN anycast addresses are global exceptions within 192.0.0.0/24.
		return true
	}
	for _, prefix := range excluded {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}
