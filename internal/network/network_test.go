package network_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"webvuln-scanner/internal/demo"
	"webvuln-scanner/internal/network"
)

func listener(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestTCPConnectAndRefusal(t *testing.T) {
	l := listener(t)
	port := l.Addr().(*net.TCPAddr).Port
	result := network.TCP(t.Context(), "127.0.0.1", port, false)
	if !result.Connected || result.Error != "" || result.Port != port || result.LatencyMS < 0 {
		t.Fatalf("unexpected connection result: %+v", result)
	}
	_ = l.Close()
	result = network.TCP(t.Context(), "127.0.0.1", port, false)
	if result.Connected || result.Error == "" {
		t.Fatalf("expected failed connection: %+v", result)
	}
}

func TestTCPExpiredDeadline(t *testing.T) {
	l := listener(t)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	result := network.TCP(ctx, "127.0.0.1", l.Addr().(*net.TCPAddr).Port, false)
	if result.Connected || !strings.Contains(result.Error, "timeout") {
		t.Fatalf("expected timeout: %+v", result)
	}
}

func TestTLSVerificationRejectsUntrustedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	host, rawPort, _ := net.SplitHostPort(server.Listener.Addr().String())
	port, _ := strconv.Atoi(rawPort)
	result := network.TCP(t.Context(), host, port, true)
	if !result.Connected || !strings.Contains(result.TLSError, "certificate") {
		t.Fatalf("expected certificate error: %+v", result)
	}
}

func TestTLSHandshakeDeadline(t *testing.T) {
	l := listener(t)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	result := network.TCP(ctx, "127.0.0.1", l.Addr().(*net.TCPAddr).Port, true)
	if !result.Connected || !strings.Contains(result.TLSError, "deadline exceeded") {
		t.Fatalf("expected TLS timeout: %+v", result)
	}
}

func udpListener(t *testing.T) *net.UDPConn {
	t.Helper()
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestUDPAAndAAAA(t *testing.T) {
	l := udpListener(t)
	go func() { _ = demo.ServeDNS(l) }()
	for record, expected := range map[dnsmessage.Type]string{dnsmessage.TypeA: "127.0.0.1", dnsmessage.TypeAAAA: "::1"} {
		result := network.UDP(t.Context(), l.LocalAddr().(*net.UDPAddr), "localhost", record)
		if result.Error != "" || len(result.Addresses) != 1 || result.Addresses[0] != expected {
			t.Errorf("unexpected result: %+v", result)
		}
	}
}

func TestUDPTimeoutAndMalformedResponse(t *testing.T) {
	l := udpListener(t)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	result := network.UDP(ctx, l.LocalAddr().(*net.UDPAddr), "localhost", dnsmessage.TypeA)
	if result.Error == "" {
		t.Fatalf("expected timeout: %+v", result)
	}
	l = udpListener(t)
	go func() {
		buffer := make([]byte, 512)
		if _, peer, err := l.ReadFromUDP(buffer); err == nil {
			_, _ = l.WriteToUDP([]byte{1, 2, 3}, peer)
		}
	}()
	result = network.UDP(t.Context(), l.LocalAddr().(*net.UDPAddr), "localhost", dnsmessage.TypeA)
	if !strings.Contains(result.Error, "malformed DNS response") {
		t.Fatalf("expected malformed response: %+v", result)
	}
}
