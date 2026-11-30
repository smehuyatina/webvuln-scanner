package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"webvuln-scanner/internal/model"
)

func TestInventoryScopeAndLimits(t *testing.T) {
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("cross-origin request reached the server")
	}))
	defer outside.Close()
	var mu sync.Mutex
	var visits []string
	var times []time.Time
	root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		visits = append(visits, r.URL.Path)
		times = append(times, time.Now())
		mu.Unlock()
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<a href="/catalog?q=first">one</a><a href="/catalog?sort=second#fragment">two</a>
<a href="/sign_out">logout</a><a href="/absolute">absolute</a><a href="` + outside.URL + `">outside</a>
<form method="POST" action="/send"><input name="mail"></form>`))
		case "/catalog":
			_, _ = w.Write([]byte(`<a href="/deep">deep</a>`))
		case "/absolute":
			http.Redirect(w, r, outside.URL, http.StatusFound)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer root.Close()
	start, _ := url.Parse(root.URL + "/?seed=private")
	endpoints, _ := Run(t.Context(), start, model.Settings{Depth: 1, MaxRequests: 10, RequestsPerSecond: 5}, nil)
	mu.Lock()
	if !slices.Equal(visits, []string{"/", "/catalog", "/absolute"}) {
		t.Errorf("unexpected requests: %v", visits)
	}
	for i := 1; i < len(times); i++ {
		if timing := times[i].Sub(times[i-1]); timing < 180*time.Millisecond {
			t.Errorf("requests spaced only %s apart", timing)
		}
	}
	mu.Unlock()

	expected := map[string]struct {
		params   []string
		status   int
		error    string
		coverage string
	}{
		"/":         {[]string{"seed"}, 200, "", model.CoverageHeadersAnalyzed},
		"/catalog":  {[]string{"q", "sort"}, 200, "", model.CoverageHeadersAnalyzed},
		"/absolute": {nil, 302, "Redirect blocked by navigation policy.", model.CoverageRedirectBlocked},
		"/sign_out": {nil, 0, "", model.CoverageNavigationPolicy},
		"/send":     {[]string{"mail"}, 0, "", model.CoverageFormOnly},
		"/deep":     {nil, 0, "", model.CoverageDepthLimit},
	}
	for _, endpoint := range endpoints {
		parsed, err := url.Parse(endpoint.URL)
		if err != nil {
			t.Fatal(err)
		}
		want, found := expected[parsed.Path]
		if !found || parsed.RawQuery != "" || !slices.Equal(endpoint.Parameters, want.params) ||
			endpoint.Status != want.status || endpoint.Error != want.error || endpoint.Coverage != want.coverage {
			t.Errorf("unexpected endpoint: %+v", endpoint)
		}
		if parsed.Path == "/send" && (endpoint.Method != "POST" || endpoint.Kind != "Form") {
			t.Errorf("form metadata missing: %+v", endpoint)
		}
		delete(expected, parsed.Path)
	}
	if len(expected) != 0 {
		t.Errorf("missing endpoints: %v", expected)
	}
}

func TestRedirectConsumesRequestBudget(t *testing.T) {
	root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("redirect exceeded request budget")
		}
		http.Redirect(w, r, "/guide", http.StatusFound)
	}))
	defer root.Close()
	start, _ := url.Parse(root.URL + "/")
	endpoints, _ := Run(t.Context(), start, model.Settings{Depth: 2, MaxRequests: 1, RequestsPerSecond: 5}, nil)
	if len(endpoints) != 2 || endpoints[0].Coverage != model.CoverageRedirect || endpoints[1].Coverage != model.CoverageRequestLimit {
		t.Fatalf("unexpected endpoints: %+v", endpoints)
	}
}

func TestQueuedPageAfterCancellation(t *testing.T) {
	root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("received request after cancellation")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<a href="/next">Next</a>`))
	}))
	defer root.Close()
	start, _ := url.Parse(root.URL + "/")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var requests int
	settings := model.Settings{Depth: 2, MaxRequests: 10, RequestsPerSecond: 5}
	endpoints, _ := Run(ctx, start, settings, func(completed int) {
		requests = completed
		cancel()
	})
	if requests != 1 || len(endpoints) != 2 || endpoints[0].ContentType != "text/html" ||
		endpoints[1].Coverage != model.CoverageInterrupted {
		t.Fatalf("unexpected interrupted crawl: %d requests, %+v", requests, endpoints)
	}
}
