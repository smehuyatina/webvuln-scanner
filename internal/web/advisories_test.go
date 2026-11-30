package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type advisoryTransport func(*http.Request) (*http.Response, error)

func (transport advisoryTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestAdvisoryLookupUsesOnlyExpectedMetadata(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: advisoryTransport(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.URL.Host != "services.nvd.nist.gov" || request.URL.Query().Get("keywordSearch") != "Juice Shop" ||
			!request.URL.Query().Has("keywordExactMatch") || request.URL.Query().Get("resultsPerPage") != "5" {
			t.Fatalf("unexpected lookup: %s", request.URL)
		}
		body := `{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","metrics":{"cvssMetricV31":[{"type":"Secondary","source":"security-advisories@github.com","cvssData":{"baseScore":4.3,"baseSeverity":"MEDIUM"}}]},"affected":[{"affectedData":[{"product":"multi-juicer"}]}],"descriptions":[{"value":"untrusted-source-text"}],"weaknesses":[{"description":[{"value":"CWE-79"}]}]}},{"cve":{"id":"CVE-2026-0999","vulnStatus":"Rejected"}},{"cve":{"id":"https://other.invalid/"}}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	handler := publicationSearch(client, nil, "")
	for _, host := range []string{"127.0.0.1", "server.internal", "https://example.org/?private=value", "localhost"} {
		result := call(t, handler, "POST", "/api/advisories", map[string]string{"host": host}, 200)
		if !strings.Contains(result.Body.String(), `"status":"skipped"`) {
			t.Fatalf("unexpected result for %q: %s", host, result.Body.String())
		}
	}
	result := call(t, handler, "POST", "/api/advisories", map[string]string{"host": "juice-shop.herokuapp.com"}, 200).Body.String()
	for _, want := range []string{`"status":"complete"`, "https://nvd.nist.gov/vuln/detail/CVE-2026-12345", "Cross-site scripting", `"score":4.3`, `"severity":"Medium"`, `"version":"3.1"`, `"publisher":"GitHub"`, `"affected_products":["multi-juicer"]`} {
		if !strings.Contains(result, want) {
			t.Fatalf("missing %q: %s", want, result)
		}
	}
	for _, unwanted := range []string{"untrusted-source-text", "CVE-2026-0999", "other.invalid"} {
		if strings.Contains(result, unwanted) {
			t.Fatalf("unexpected %q: %s", unwanted, result)
		}
	}
	if requests != 1 {
		t.Fatalf("expected one upstream request, got %d", requests)
	}
}

func TestAdvisoryLookupKeepsUnavailableDistinctFromNoMatches(t *testing.T) {
	for _, status := range []int{200, 429} {
		client := &http.Client{Transport: advisoryTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"vulnerabilities":[]}`))}, nil
		})}
		response := call(t, publicationSearch(client, nil, ""), "POST", "/api/advisories", map[string]string{"host": "example.org"}, 200)
		want := `"status":"complete"`
		if status == 429 {
			want = `"status":"unavailable"`
		}
		if !strings.Contains(response.Body.String(), want) {
			t.Fatalf("expected %s: %s", want, response.Body.String())
		}
	}
}

func TestPublishedCVSSPrefersPrimaryWithValidScore(t *testing.T) {
	var metrics map[string][]nvdMetric
	data := `{"cvssMetricV40":[{"cvssData":{"baseScore":99,"baseSeverity":"HIGH"}}],"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":4.3,"baseSeverity":"MEDIUM"}},{"type":"Primary","cvssData":{"baseScore":8.8,"baseSeverity":"HIGH"}}]}`
	if err := json.Unmarshal([]byte(data), &metrics); err != nil {
		t.Fatal(err)
	}
	want := advisoryCVSS{Score: 8.8, Severity: "High", Version: "3.1"}
	if got := publishedCVSS(metrics); got == nil || *got != want {
		t.Fatalf("expected %+v, got %+v", want, got)
	}
	if got := publishedCVSS(nil); got != nil {
		t.Fatalf("missing scores must stay unrated: %+v", got)
	}
}

func TestPublicationSearchUsesPeriodAndKeepsSourceTypesDistinct(t *testing.T) {
	client := &http.Client{Transport: advisoryTransport(func(request *http.Request) (*http.Response, error) {
		query := request.URL.Query()
		today := time.Now().UTC().Format(time.DateOnly)
		var body string
		switch request.URL.Host {
		case "services.nvd.nist.gov":
			if !query.Has("pubStartDate") || !query.Has("pubEndDate") || query.Get("keywordSearch") != "example.org" {
				t.Errorf("unexpected NVD query: %s", request.URL)
			}
			body = `{"vulnerabilities":[{"cve":{"id":"CVE-2026-1234","published":"` + today + `T01:00:00.000","cisaExploitAdd":"` + today + `"}},{"cve":{"id":"CVE-2020-1234","published":"2020-01-01T00:00:00.000"}}]}`
		case "api.search.brave.com":
			if !strings.Contains(query.Get("q"), "site:example.org ") || !strings.HasSuffix(query.Get("freshness"), "to"+today) || request.Header.Get("X-Subscription-Token") != "test-key" {
				t.Errorf("unexpected Brave query: %s", request.URL)
			}
			body = `{"web":{"results":[{"title":"Information about a data security incident","url":"https://news.example.org/notice?token=private","page_age":"` + today + `T01:00:00"},{"title":"Unrelated data breach","url":"https://example.org.other.org/story","page_age":"` + today + `T01:00:00"},{"title":"Old ransomware notice","url":"https://example.org/old","page_age":"2020-01-01"}]}}`
		default:
			t.Errorf("unexpected provider: %s", request.URL)
			return nil, io.ErrUnexpectedEOF
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	model := newManagementAI("test-model")
	model.client = &http.Client{Transport: advisoryTransport(func(request *http.Request) (*http.Response, error) {
		payload, err := io.ReadAll(request.Body)
		if err != nil || !strings.Contains(string(payload), "CVE-2026-1234") ||
			!strings.Contains(string(payload), "Information about a data security incident") || strings.Contains(string(payload), "token=private") {
			t.Errorf("unexpected model input: %s (%v)", payload, err)
		}
		body := `{"response":"{\"explanation\":\"CISA lists the CVE. The incident headline requires verification.\"}","done":true}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	handler := publicationSearch(client, model, "test-key")
	body := call(t, handler, "POST", "/api/advisories", map[string]string{"host": "example.org", "period": "month"}, 200).Body.String()
	for _, expected := range []string{`"period":"month"`, `"incident_status":"complete"`, `"ai_status":"complete"`, "known_exploited_since", "https://news.example.org/notice", "requires verification"} {
		if !strings.Contains(body, expected) {
			t.Fatalf("missing %s in %s", expected, body)
		}
	}
	for _, forbidden := range []string{"CVE-2020", "other.org", "token=private", "/old"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("unexpected %s in %s", forbidden, body)
		}
	}
	call(t, handler, "POST", "/api/advisories", map[string]string{"host": "example.org", "period": "tomorrow"}, 400)
}

func TestYearSearchUsesBoundedNVDWindows(t *testing.T) {
	end := time.Date(2026, time.March, 31, 9, 0, 0, 0, time.UTC)
	month, _ := publicationStart("month", end)
	if !month.Equal(time.Date(2026, time.February, 28, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("one month before March 31: %v", month)
	}
	start, _ := publicationStart("year", end)
	requests := 0
	client := &http.Client{Transport: advisoryTransport(func(request *http.Request) (*http.Response, error) {
		requests++
		query := request.URL.Query()
		from, errA := time.Parse(time.RFC3339Nano, query.Get("pubStartDate"))
		to, errB := time.Parse(time.RFC3339Nano, query.Get("pubEndDate"))
		if errA != nil || errB != nil || !to.Equal(end) || to.Sub(from) > 120*24*time.Hour || from.Before(start) {
			t.Fatalf("invalid publication window: %s", request.URL)
		}
		end = from.Add(-time.Millisecond)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"vulnerabilities":[]}`))}, nil
	})}
	records, status := queryPublicationPeriod(context.Background(), client, "Example", start, end)
	if len(records) != 0 || status != "complete" || requests != 4 {
		t.Fatalf("year lookup returned %d records, %q, %d requests", len(records), status, requests)
	}
}
