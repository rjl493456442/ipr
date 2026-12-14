package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxResponseBytes = 128

type Probe struct {
	providers map[int][]string
	timeout   time.Duration
	iface     string
	resolve   func(context.Context, string, string) ([]netip.Addr, error)
	runIP     func(context.Context, ...string) ([]byte, error)
	dial      func(context.Context, string, string, string) (net.Conn, error)
}

func DefaultProviders() map[int][]string {
	return map[int][]string{
		4: {"https://api.ipify.org", "https://4.ident.me"},
		6: {"https://api6.ipify.org", "https://6.ident.me"},
	}
}

func New(providers map[int][]string, timeout time.Duration, iface string) *Probe {
	return &Probe{
		providers: providers,
		timeout:   timeout,
		iface:     iface,
		resolve:   net.DefaultResolver.LookupNetIP,
		runIP: func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "ip", args...).Output()
		},
		dial: dialOnInterface,
	}
}

func (p *Probe) Detect(ctx context.Context, family int) (string, error) {
	if family != 4 && family != 6 {
		return "", fmt.Errorf("unsupported IP family %d", family)
	}
	var failures []string
	for _, raw := range p.providers[family] {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		endpoint, err := url.Parse(raw)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
			failures = append(failures, "provider URL must be HTTPS with a host and no credentials or fragment")
			continue
		}
		endpointCtx, cancel := context.WithTimeout(ctx, p.timeout)
		address, err := p.detectProvider(endpointCtx, family, endpoint)
		cancel()
		if err == nil {
			return address, nil
		}
		failures = append(failures, endpoint.Hostname()+": "+err.Error())
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(failures) == 0 {
		failures = append(failures, "no providers configured")
	}
	return "", fmt.Errorf("IPv%d direct probe failed: %s", family, strings.Join(failures, "; "))
}

func (p *Probe) detectProvider(ctx context.Context, family int, endpoint *url.URL) (string, error) {
	port := endpoint.Port()
	if port == "" {
		port = "443"
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", errors.New("provider has an invalid port")
	}
	port = strconv.FormatUint(portNumber, 10)
	addresses, err := p.resolve(ctx, fmt.Sprintf("ip%d", family), endpoint.Hostname())
	if err != nil {
		if ctx.Err() != nil {
			return "", errors.New("provider DNS lookup timed out or was canceled")
		}
		return "", fmt.Errorf("no IPv%d address could be resolved", family)
	}
	seen := make(map[netip.Addr]bool)
	var failures []string
	for _, address := range addresses {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if family == 4 {
			address = address.Unmap()
		}
		if !matchesFamily(address, family) || address.Zone() != "" || seen[address] {
			continue
		}
		seen[address] = true
		iface := p.iface
		if iface == "" {
			iface, err = p.routeInterface(ctx, family, address.String(), port)
			if err != nil {
				failures = append(failures, err.Error())
				continue
			}
		}
		numericAddress := net.JoinHostPort(address.String(), port)
		public, err := p.fetch(ctx, endpoint, numericAddress, iface, family)
		if err == nil {
			return public, nil
		}
		failures = append(failures, err.Error())
	}
	if len(failures) == 0 {
		return "", errors.New("no eligible provider addresses")
	}
	return "", errors.New(strings.Join(unique(failures), "; "))
}

func unique(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}

func (p *Probe) fetch(ctx context.Context, endpoint *url.URL, numericAddress, iface string, family int) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", errors.New("invalid HTTPS request")
	}
	request.Header.Set("Accept", "text/plain")
	request.Header.Set("Accept-Encoding", "identity")
	transport := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return p.dial(ctx, fmt.Sprintf("tcp%d", family), numericAddress, iface)
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    p.timeout,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 * 1024,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return "", safeRequestError(err, iface)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("provider returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return "", safeRequestError(err, iface)
	}
	return publicAddress(body, family)
}

func safeRequestError(err error, iface string) error {
	var bindErr *interfaceBindError
	var certificateErr *tls.CertificateVerificationError
	var networkErr net.Error
	switch {
	case errors.As(err, &bindErr):
		return bindErr
	case errors.As(err, &certificateErr):
		return errors.New("provider TLS certificate verification failed")
	case errors.As(err, &networkErr) && networkErr.Timeout():
		return fmt.Errorf("HTTPS request through interface %q timed out", iface)
	default:
		return fmt.Errorf("HTTPS request through interface %q failed", iface)
	}
}

type interfaceBindError struct {
	iface string
	err   error
}

func (e *interfaceBindError) Error() string {
	return fmt.Sprintf("cannot bind to interface %q: %v", e.iface, e.err)
}
