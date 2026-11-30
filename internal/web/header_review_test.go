package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"webvuln-scanner/internal/report"
	"webvuln-scanner/internal/scan"
)

func TestHeaderReviewUsesOnlyPastedData(t *testing.T) {
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
	}))
	defer target.Close()

	store, err := report.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := Handler(scan.New(store), store, testHost)
	input := headerReviewInput{
		URL:     target.URL + "/catalog?token=query-secret#section",
		Headers: "HTTP/2 200\r\nContent-Type: text/html\r\nSet-Cookie: one=cookie-secret\r\nSet-Cookie: two=other-secret; HttpOnly; SameSite=Lax\r\n",
	}
	response := call(t, handler, "POST", "/api/header-review", input, 200)
	var result headerReviewResult
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.URL != target.URL+"/catalog" || result.Status != 200 || len(result.Findings) != 6 ||
		strings.Contains(response.Body.String(), "secret") {
		t.Fatalf("unexpected findings or leaked values: %+v", result)
	}
	for _, bad := range []headerReviewInput{
		{URL: target.URL, Status: 201, Headers: input.Headers},
		{URL: target.URL, Status: 302, Headers: "Location: /next"},
		{URL: target.URL, Status: 200, Headers: "Content-Type: text/html\n\nContent-Type: application/json"},
		{URL: target.URL, Status: 200, Headers: strings.Repeat("x", maxReviewHeaders+1)},
		{URL: "file:///tmp/example", Status: 200, Headers: "Content-Type: text/html"},
	} {
		call(t, handler, "POST", "/api/header-review", bad, 400)
	}
	secure := headerReviewInput{
		URL: "https://example.invalid/",
		Headers: ":status: 200\ncontent-type: text/html\ncontent-security-policy: default-src 'none'; frame-ancestors 'none'\n" +
			"referrer-policy: no-referrer\nx-content-type-options: nosniff\nstrict-transport-security: max-age=86400",
	}
	result = headerReviewResult{}
	response = call(t, handler, "POST", "/api/header-review", secure, 200)
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Findings) != 0 {
		t.Fatalf("hardened snapshot was not accepted: %s", response.Body)
	}
	if requests.Load() != 0 {
		t.Fatal("header review contacted the submitted URL")
	}
	history, err := store.List()
	if err != nil || len(history) != 0 {
		t.Fatalf("header review unexpectedly persisted a scan: %v, %v", history, err)
	}
}
