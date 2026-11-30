package web

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchHeaderReviewOneRequest(t *testing.T) {
	requests := make(chan string, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.URL.RequestURI()
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("lookup sent credentials")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Set-Cookie", "session=cookie-secret; HttpOnly")
		w.Header().Set("X-Custom", "header-secret")
		w.Write([]byte("body-secret"))
	}))
	defer server.Close()

	dialer := net.Dialer{}
	client := headerFetchClient(func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "example.com:80" {
			t.Errorf("unexpected destination %q", address)
		}
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	})
	handler := fetchHeaders(client)
	response := call(t, handler, "POST", "/api/header-review/fetch", map[string]string{
		"url": "http://example.com/test?key=query-secret#fragment",
	}, 200)
	body := response.Body.String()
	for _, wanted := range []string{`"status":200`, `"protocol":"HTTP/1.1"`, "MIME Sniffing", "Content-Type: text/html", "Set-Cookie: [value hidden]"} {
		if !strings.Contains(body, wanted) {
			t.Fatalf("missing %q in result: %s", wanted, body)
		}
	}
	if strings.Contains(body, "-secret") || strings.Contains(body, "#fragment") {
		t.Fatalf("private response values leaked: %s", body)
	}
	response = call(t, handler, "POST", "/api/header-review/fetch", map[string]string{
		"url": "http://example.com/redirect",
	}, 200)
	if !strings.Contains(response.Body.String(), `"status":302,"findings":[]`) {
		t.Fatal(response.Body.String())
	}
	if len(requests) != 2 || <-requests != "GET /test?key=query-secret" || <-requests != "GET /redirect" {
		t.Fatal("unexpected request sequence")
	}
}

func TestFetchHeaderReviewRejectsNonPublicDestinations(t *testing.T) {
	handler := fetchHeaders(headerFetchClient(dialPublicReview))
	for _, target := range []string{
		"http://127.1.2.3/", "http://localhost/", "http://[::ffff:127.0.0.1]/",
		"http://[64:ff9b::a9fe:a9fe]/", "http://169.254.169.254/",
		"http://10.0.0.1/", "https://100.64.1.1/", "https://192.0.2.22/",
		"https://vm.home.arpa/", "https://example.com:8443/", "https://user:secret@example.com/",
	} {
		call(t, handler, "POST", "/api/header-review/fetch", map[string]string{"url": target}, 400)
	}
}
