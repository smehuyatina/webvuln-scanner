package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"webvuln-scanner/internal/demo"
	"webvuln-scanner/internal/model"
	"webvuln-scanner/internal/report"
	"webvuln-scanner/internal/scan"
)

const testHost = "127.0.0.1:8080"

func call(t *testing.T, handler http.Handler, method, path string, body any, status int) *httptest.ResponseRecorder {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, "http://"+testHost+path, bytes.NewReader(data))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("%s %s returned %d: %s", method, path, response.Code, response.Body.String())
	}
	return response
}

func waitForFile(t *testing.T, store report.Store, id string) model.Scan {
	t.Helper()
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if result, err := store.Get(id); err == nil {
			return result
		}
		select {
		case <-deadline:
			t.Fatal("scan did not persist")
		case <-ticker.C:
		}
	}
}

func TestScanAPIAndExports(t *testing.T) {
	site := httptest.NewServer(demo.Web(false))
	defer site.Close()
	dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	go func() { _ = demo.ServeDNS(dns) }()

	dir := t.TempDir()
	store, err := report.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	handler := Handler(scan.New(store), store, testHost)
	if page := call(t, handler, "GET", "/", nil, 200); !strings.Contains(page.Body.String(), "Start scan") {
		t.Fatal("dashboard template missing")
	}
	call(t, handler, "GET", "/static/app.js", nil, 200)
	call(t, handler, "POST", "/api/scans", model.Settings{Target: "http://192.0.2.1"}, 400)
	settings := model.Settings{
		Target: site.URL + "/?token=secret-value", Resolver: dns.LocalAddr().String(),
		Depth: 2, MaxRequests: 10, RequestsPerSecond: 5,
	}
	response := call(t, handler, "POST", "/api/scans", settings, 202)
	var started model.Scan
	if err := json.Unmarshal(response.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(response.Body.String(), "secret-value") {
		t.Fatal("query value leaked")
	}
	result := waitForFile(t, store, started.ID)
	if result.Status != "Completed" || len(result.TCP) != 1 || !result.TCP[0].Connected ||
		result.HTTPRequests == nil || *result.HTTPRequests != 3 || len(result.DNS) != 2 || len(result.Endpoints) != 5 || len(result.Findings) != 6 {
		t.Fatalf("unexpected scan result: %+v", result)
	}
	for _, endpoint := range result.Endpoints {
		if endpoint.Kind == "Page" && (endpoint.HTTPProtocol != "HTTP/1.1" || endpoint.ResponseHeadersMS <= 0) {
			t.Fatalf("response metadata missing: %+v", endpoint)
		}
		if endpoint.Kind == "Form" && (endpoint.HTTPProtocol != "" || endpoint.ResponseHeadersMS != 0) {
			t.Fatalf("unexpected response metadata for a form: %+v", endpoint)
		}
	}
	// Simulate a restart to verify history and exports only depend on persisted state.
	store, err = report.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	handler = Handler(scan.New(store), store, testHost)
	history := call(t, handler, "GET", "/api/scans", nil, 200)
	if !strings.Contains(history.Body.String(), started.ID) {
		t.Fatal("history omitted saved scan")
	}
	call(t, handler, "GET", "/api/scans/"+started.ID, nil, 200)
	for _, kind := range []string{"json", "html"} {
		export := call(t, handler, "GET", "/api/scans/"+started.ID+"/"+kind, nil, 200)
		if !strings.Contains(export.Header().Get("Content-Disposition"), "."+kind) ||
			!strings.Contains(export.Body.String(), "Content Security Policy") ||
			!strings.Contains(export.Body.String(), model.CoverageFormOnly) ||
			!strings.Contains(export.Body.String(), "HTTP/1.1") ||
			strings.Contains(export.Body.String(), "secret-value") {
			t.Fatalf("invalid %s export", kind)
		}
	}
}

func TestCancelScanWhileWaitingForHTTP(t *testing.T) {
	entered := make(chan struct{})
	released := make(chan struct{})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-r.Context().Done():
		case <-released:
		}
	}))
	defer site.Close()
	defer close(released)
	store, err := report.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	manager := scan.New(store)
	handler := Handler(manager, store, testHost)
	settings := model.Settings{Target: site.URL, Depth: 1, MaxRequests: 3, RequestsPerSecond: 5}
	call(t, handler, "POST", "/api/scans", settings, 202)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("crawler did not request the root")
	}
	current := manager.Current()
	call(t, handler, "POST", "/api/scans", settings, 409)
	call(t, handler, "POST", "/api/scans/"+current.ID+"/cancel", nil, 202)
	if result := waitForFile(t, store, current.ID); result.Status != "Cancelled" {
		t.Fatalf("expected cancelled report, got %q", result.Status)
	}
}

func TestRejectUntrustedDashboardRequests(t *testing.T) {
	store, err := report.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := Handler(scan.New(store), store, testHost)
	for _, request := range []*http.Request{
		httptest.NewRequest("GET", "http://example.test/", nil),
		httptest.NewRequest("POST", "http://"+testHost+"/api/scans", io.NopCloser(strings.NewReader("{}"))),
	} {
		request.Header.Set("Origin", "https://example.test")
		request.Header.Set("Sec-Fetch-Site", "cross-site")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Errorf("unexpected response %d", response.Code)
		}
	}
}

func TestCompareSavedScans(t *testing.T) {
	const target = "http://127.0.0.1:8090/"
	store, err := report.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := model.Scan{
		ID: strings.Repeat("a", 32), Settings: model.Settings{Target: target}, Status: "Completed",
		Started: time.Now().Add(-time.Hour),
		Findings: []model.Finding{
			{Category: "Content Security Policy", URL: target},
			{Category: "Referrer Policy", URL: target},
			{Category: "MIME Sniffing", URL: target + "catalog"},
			{Category: "MIME Sniffing", URL: target + "guide"},
			{Category: "Referrer Policy", URL: target + "data"},
		},
	}
	second := model.Scan{
		ID: strings.Repeat("b", 32), Settings: first.Settings, Status: first.Status,
		Started: first.Started.Add(time.Minute),
		Endpoints: []model.Endpoint{
			{Kind: "Page", URL: target, Status: 200},
			{Kind: "Page", URL: target + "catalog", Status: 503},
			{Kind: "Form", URL: target + "guide"},
			{Kind: "Page", URL: target + "data", Status: 200, Coverage: model.CoverageHeadersAnalyzed, ContentType: "application/json"},
		},
		Findings: []model.Finding{
			{Category: "Referrer Policy", URL: target},
			{Category: "Technology Disclosure", URL: target, Evidence: "<unsafe>"},
		},
	}
	cancelled := second
	cancelled.ID, cancelled.Status = strings.Repeat("c", 32), "Cancelled"
	other := second
	other.ID, other.Settings.Target = strings.Repeat("d", 32), target+"guide"
	for _, scan := range []model.Scan{first, second, cancelled, other} {
		if err := store.Save(scan); err != nil {
			t.Fatal(err)
		}
	}
	handler := Handler(scan.New(store), store, testHost)
	compare := func(later, earlier string, status int) *httptest.ResponseRecorder {
		return call(t, handler, "GET", "/api/scans/"+later+"/compare?baseline="+earlier, nil, status)
	}
	var changes []report.Change
	response := compare(second.ID, first.ID, 200)
	if err := json.Unmarshal(response.Body.Bytes(), &changes); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"Referrer Policy " + target:           report.StillObserved,
		"Technology Disclosure " + target:     report.NewlyObserved,
		"Content Security Policy " + target:   report.NoLongerObserved,
		"MIME Sniffing " + target + "catalog": report.InsufficientEvidence,
		"Referrer Policy " + target + "data":  report.InsufficientEvidence,
		"MIME Sniffing " + target + "guide":   report.InsufficientEvidence,
	}
	for _, change := range changes {
		key := change.Finding.Category + " " + change.Finding.URL
		if change.Kind != want[key] {
			t.Errorf("%s = %q, want %q", key, change.Kind, want[key])
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missing changes: %v", want)
	}
	compare(first.ID, second.ID, 400)
	compare(second.ID, second.ID, 400)
	compare(cancelled.ID, first.ID, 400)
	compare(other.ID, first.ID, 400)
	compare(second.ID, "", 400)
	compare(second.ID, strings.Repeat("e", 32), 404)

	exportPath := "/api/scans/" + second.ID + "/compare/"
	baseline := "?baseline=" + first.ID
	data := call(t, handler, "GET", exportPath+"json"+baseline, nil, 200)
	var export comparisonReport
	if err := json.Unmarshal(data.Body.Bytes(), &export); err != nil {
		t.Fatal(err)
	}
	if export.Earlier.ID != first.ID || export.Later.ID != second.ID ||
		!export.Earlier.Started.Equal(first.Started) || !slices.Equal(export.Changes, changes) {
		t.Fatalf("JSON export did not preserve the selected reports: %s", data.Body.String())
	}
	wantCounts := []comparisonCount{
		{Kind: report.NewlyObserved, Count: 1},
		{Kind: report.StillObserved, Count: 1},
		{Kind: report.NoLongerObserved, Count: 1},
		{Kind: report.InsufficientEvidence, Count: 3},
	}
	if !slices.Equal(export.Summary, wantCounts) || !strings.Contains(data.Header().Get("Content-Disposition"), ".json") {
		t.Fatalf("invalid JSON attachment: %+v", export.Summary)
	}
	html := call(t, handler, "GET", exportPath+"html"+baseline, nil, 200)
	if !strings.Contains(html.Header().Get("Content-Disposition"), ".html") ||
		!strings.Contains(html.Body.String(), "Insufficient evidence (3)") ||
		!strings.Contains(html.Body.String(), "&lt;unsafe&gt;") ||
		strings.Contains(html.Body.String(), "<unsafe>") {
		t.Fatal("HTML attachment is missing a comparison result or failed to escape evidence")
	}
	call(t, handler, "GET", exportPath+"pdf"+baseline, nil, 404)
	call(t, handler, "GET", exportPath+"html?baseline="+second.ID, nil, 400)
}
