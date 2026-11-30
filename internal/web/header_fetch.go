package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"webvuln-scanner/internal/headers"
	"webvuln-scanner/internal/model"
)

var errNonPublic = errors.New("address is not public")

// Also exclude special-purpose ranges that IsGlobalUnicast permits.
var excludedReviewNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicReviewIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, network := range excludedReviewNetworks {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func dialPublicReview(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	var addresses []netip.Addr
	if err == nil {
		addresses = []netip.Addr{ip}
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
		if err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		return nil, errNonPublic
	}
	for _, ip := range addresses {
		if !publicReviewIP(ip) {
			return nil, errNonPublic
		}
	}
	// Connect to the vetted numeric address without resolving the host again.
	dialer := net.Dialer{Timeout: 2 * time.Second}
	for _, ip := range addresses {
		connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if dialErr == nil {
			return connection, nil
		}
		err = dialErr
		if ctx.Err() != nil {
			break
		}
	}
	return nil, err
}

func publicReviewURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if len(raw) > 2048 || err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("enter a public HTTP or HTTPS URL without credentials")
	}
	if port := u.Port(); port != "" && !(u.Scheme == "http" && port == "80") && !(u.Scheme == "https" && port == "443") {
		return nil, errors.New("use port 80 for HTTP or 443 for HTTPS")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicReviewIP(ip) {
			return nil, errNonPublic
		}
	} else if !strings.Contains(host, ".") || strings.Contains(host, "%") || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || host == "home.arpa" || strings.HasSuffix(host, ".home.arpa") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") {
		return nil, errNonPublic
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

type fetchedReview struct {
	headerReviewResult
	Protocol      string   `json:"protocol"`
	ElapsedMS     int64    `json:"elapsed_ms"`
	HeaderPreview []string `json:"header_preview"`
}

func headerFetchClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext: dial, DisableKeepAlives: true, DisableCompression: true,
			ForceAttemptHTTP2: true, MaxResponseHeaderBytes: maxReviewHeaders,
			TLSHandshakeTimeout: 4 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetchHeaders(client *http.Client) http.HandlerFunc {
	slot := make(chan struct{}, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			URL string `json:"url"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		d.DisallowUnknownFields()
		if err := d.Decode(&input); err != nil || d.Decode(new(any)) != io.EOF {
			fail(w, http.StatusBadRequest, "Invalid URL input.")
			return
		}
		target, err := publicReviewURL(input.URL)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error()+".")
			return
		}
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			fail(w, http.StatusTooManyRequests, "A header request is already running. Try again in a moment.")
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target.String(), nil)
		if err != nil {
			fail(w, http.StatusBadRequest, "Invalid HTTP URL.")
			return
		}
		request.Header.Set("User-Agent", "WebVuln-HeaderReview")
		started := time.Now()
		response, err := client.Do(request)
		elapsed := time.Since(started).Milliseconds()
		if errors.Is(err, errNonPublic) {
			fail(w, http.StatusBadRequest, "The host must resolve to public addresses.")
			return
		}
		if err != nil {
			fail(w, http.StatusBadGateway, "Could not retrieve response headers. Check the URL or use a browser capture.")
			return
		}
		response.Body.Close()
		target.RawQuery, target.ForceQuery = "", false
		findings := headers.Review(target, response)
		if findings == nil {
			findings = []model.Finding{}
		}
		writeJSON(w, http.StatusOK, fetchedReview{
			headerReviewResult: headerReviewResult{URL: target.String(), Status: response.StatusCode, Findings: findings},
			Protocol:           response.Proto, ElapsedMS: elapsed, HeaderPreview: reviewHeaderPreview(response.Header),
		})
	}
}

func reviewHeaderPreview(header http.Header) []string {
	preview := make([]string, 0, len(header))
	for name, values := range header {
		switch name {
		case "Content-Type", "Referrer-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options":
			for _, value := range values {
				preview = append(preview, name+": "+value)
			}
		default:
			preview = append(preview, name+": [value hidden]")
		}
	}
	sort.Strings(preview)
	return preview
}
