package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"webvuln-scanner/internal/crawler"
	"webvuln-scanner/internal/model"
	"webvuln-scanner/internal/network"
	"webvuln-scanner/internal/report"
	"webvuln-scanner/internal/scope"
)

var ErrBusy = errors.New("a scan is already running")

type Manager struct {
	mu      sync.Mutex
	current *model.Scan
	cancel  context.CancelFunc
	done    chan struct{}
	store   report.Store
}

func New(store report.Store) *Manager {
	return &Manager{store: store}
}

func validate(settings *model.Settings) (*url.URL, *net.UDPAddr, error) {
	if len(settings.Target) > 2048 {
		return nil, nil, fmt.Errorf("target URL is too long")
	}
	parsed, err := url.Parse(settings.Target)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid target URL")
	}
	target, err := scope.Normalize(parsed)
	if err != nil {
		return nil, nil, err
	}
	if !scope.Navigable(target) {
		return nil, nil, fmt.Errorf("target path is excluded by the navigation policy")
	}
	if settings.Depth < 0 || settings.Depth > 5 || settings.MaxRequests < 1 ||
		settings.MaxRequests > 100 || settings.RequestsPerSecond < 1 || settings.RequestsPerSecond > 5 {
		return nil, nil, fmt.Errorf("use depth 0–5, request count 1–100, and rate 1–5 requests per second")
	}
	if len(settings.Ports) > 5 {
		return nil, nil, fmt.Errorf("enter at most five additional TCP ports")
	}
	for _, port := range settings.Ports {
		if port < 1 || port > 65535 {
			return nil, nil, fmt.Errorf("TCP ports must be between 1 and 65535")
		}
	}
	settings.Ports = slices.Clone(settings.Ports)
	slices.Sort(settings.Ports)
	settings.Ports = slices.Compact(settings.Ports)
	if settings.Resolver != "" {
		resolver, err := scope.ResolverAddress(settings.Resolver)
		return target, resolver, err
	}
	return target, nil, nil
}

func (manager *Manager) Start(settings model.Settings) (model.Scan, error) {
	target, resolver, err := validate(&settings)
	if err != nil {
		return model.Scan{}, err
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.cancel != nil {
		return model.Scan{}, ErrBusy
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return model.Scan{}, err
	}
	redacted := *target
	redacted.RawQuery, redacted.ForceQuery = "", false
	settings.Target = redacted.String()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	manager.cancel = cancel
	manager.done = make(chan struct{})
	scan := model.Scan{
		ID: hex.EncodeToString(id[:]), Status: "Running", Stage: "TCP connections",
		Settings: settings, Started: time.Now().UTC(), HTTPRequests: new(int),
		TCP: []model.TCP{}, DNS: []model.DNS{}, Endpoints: []model.Endpoint{}, Findings: []model.Finding{},
	}
	initial := scan
	manager.current = &initial
	go manager.run(ctx, scan, target, resolver)
	return initial, nil
}

func (manager *Manager) Current() *model.Scan {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.current == nil {
		return nil
	}
	copy := *manager.current
	return &copy
}

func (manager *Manager) Cancel(id string) bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.cancel == nil || manager.current.ID != id {
		return false
	}
	manager.cancel()
	return true
}

func (manager *Manager) Shutdown(ctx context.Context) error {
	manager.mu.Lock()
	if manager.cancel == nil {
		manager.mu.Unlock()
		return nil
	}
	manager.cancel()
	done := manager.done
	manager.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (manager *Manager) publish(result model.Scan) {
	result.TCP = slices.Clone(result.TCP)
	result.DNS = slices.Clone(result.DNS)
	result.Findings = slices.Clone(result.Findings)
	manager.mu.Lock()
	manager.current = &result
	manager.mu.Unlock()
}

func (manager *Manager) run(ctx context.Context, result model.Scan, target *url.URL, resolver *net.UDPAddr) {
	ports := []int{scope.Port(target)}
	for _, port := range result.Settings.Ports {
		if port != ports[0] {
			ports = append(ports, port)
		}
	}
	for _, port := range ports {
		if ctx.Err() != nil {
			break
		}
		entry := network.TCP(ctx, target.Hostname(), port, target.Scheme == "https" && port == ports[0])
		slog.Info("TCP connection", "scan", result.ID, "host", entry.Host, "port", port,
			"connected", entry.Connected, "latency_ms", entry.LatencyMS, "error", entry.Error,
			"tls_error", entry.TLSError)
		result.TCP = append(result.TCP, entry)
		if entry.TLSError != "" && ctx.Err() == nil {
			result.Findings = append(result.Findings, model.Finding{
				Category: "TLS Handshake", Severity: "Review", URL: result.Settings.Target,
				Evidence: entry.TLSError, Impact: "Clients may be unable to establish a trusted HTTPS connection.", Confidence: "Observed connection error",
				Remediation: "Check the certificate chain, expiration, hostname, and TLS settings.",
			})
		}
		manager.publish(result)
	}
	if resolver != nil && ctx.Err() == nil {
		result.Stage = "UDP DNS"
		manager.publish(result)
		for _, record := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			if ctx.Err() != nil {
				break
			}
			entry := network.UDP(ctx, resolver, "localhost", record)
			slog.Info("UDP DNS query", "scan", result.ID, "resolver", entry.Resolver,
				"type", entry.Type, "latency_ms", entry.LatencyMS, "error", entry.Error)
			result.DNS = append(result.DNS, entry)
			manager.publish(result)
		}
	}
	if ctx.Err() == nil {
		result.Stage = "Endpoint inventory and HTTP configuration"
		manager.publish(result)
		endpoints, findings := crawler.Run(ctx, target, result.Settings, func(completed int) {
			result.HTTPRequests = &completed
			manager.publish(result)
		})
		result.Endpoints = endpoints
		result.Findings = append(result.Findings, findings...)
	}
	manager.finish(ctx, result)
}

func (manager *Manager) finish(ctx context.Context, result model.Scan) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	defer close(manager.done)
	result.Status, result.Stage = "Completed", "Finished"
	switch ctx.Err() {
	case context.Canceled:
		result.Status = "Cancelled"
	case context.DeadlineExceeded:
		result.Status = "Timed out"
	}
	finished := time.Now().UTC()
	result.Finished = &finished
	if err := manager.store.Save(result); err != nil {
		slog.Error("Could not save report", "scan", result.ID, "error", err)
		result.Error = "Could not save the report. See server logs."
	}
	manager.current = &result
	manager.cancel()
	manager.cancel = nil
}
