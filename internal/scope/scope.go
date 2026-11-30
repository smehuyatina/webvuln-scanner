package scope

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func Port(u *url.URL) int {
	if port := u.Port(); port != "" {
		n, _ := strconv.Atoi(port)
		return n
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback()
}

func Normalize(u *url.URL) (*url.URL, error) {
	result := *u
	result.Scheme = strings.ToLower(result.Scheme)
	if (result.Scheme != "http" && result.Scheme != "https") || result.User != nil || result.Opaque != "" {
		return nil, fmt.Errorf("expected an HTTP or HTTPS URL without credentials")
	}
	host := strings.ToLower(result.Hostname())
	if host != "localhost" && !loopback(host) {
		return nil, fmt.Errorf("target must use localhost or a loopback IP")
	}
	port := Port(&result)
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port")
	}
	result.Host = host
	if strings.Contains(host, ":") {
		result.Host = "[" + host + "]"
	}
	if (result.Scheme == "http" && port != 80) || (result.Scheme == "https" && port != 443) {
		result.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if result.Path == "" {
		result.Path = "/"
	}
	result.Fragment, result.RawFragment = "", ""
	// Resolve dot segments without collapsing distinct escaped path separators.
	return new(url.URL).ResolveReference(&result), nil
}

func SameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host
}

func Navigable(u *url.URL) bool {
	blocked := map[string]bool{
		"logout": true, "signout": true, "logoff": true, "delete": true,
		"remove": true, "destroy": true, "reset": true, "purchase": true,
		"checkout": true, "unsubscribe": true, "revoke": true,
		"activate": true, "deactivate": true, "shutdown": true,
		"update": true, "submit": true, "confirm": true, "create": true,
	}
	normalized := strings.NewReplacer(
		"log-out", "logout", "sign-out", "signout", "log-off", "logoff",
		"log_out", "logout", "sign_out", "signout", "log_off", "logoff",
	).Replace(strings.ToLower(u.Path))
	for _, word := range strings.FieldsFunc(normalized, func(r rune) bool {
		return r < 'a' || r > 'z'
	}) {
		if blocked[word] {
			return false
		}
	}
	return !strings.Contains(u.Path, "\\")
}

func Dial(ctx context.Context, _ string, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses := []string{host}
	if host == "localhost" {
		resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		addresses = nil
		for _, ip := range resolved {
			addresses = append(addresses, ip.String())
		}
	}
	for _, ip := range addresses {
		if !loopback(ip) {
			return nil, fmt.Errorf("resolution returned a non-loopback address")
		}
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	var lastErr error = fmt.Errorf("no loopback addresses resolved")
	for _, ip := range addresses {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func ResolverAddress(value string) (*net.UDPAddr, error) {
	peer, err := netip.ParseAddrPort(value)
	if err != nil || !loopback(peer.Addr().String()) || peer.Port() == 0 {
		return nil, fmt.Errorf("DNS resolver must be a numeric loopback IP and port")
	}
	return net.UDPAddrFromAddrPort(peer), nil
}

func Client() *http.Client {
	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			DialContext:            Dial,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 64 * 1024,
			TLSHandshakeTimeout:    2 * time.Second,
		},
		// The crawler handles each redirect as a separate, budgeted request.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
