package headers

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHardenedPage(t *testing.T) {
	u, _ := url.Parse("https://localhost/")
	header := http.Header{}
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", "default-src 'none'")
	header.Set("Strict-Transport-Security", "max-age=86400")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Add("Set-Cookie", "session=secret; Secure; HttpOnly; SameSite=Strict")
	if findings := Analyze(u, &http.Response{Header: header, StatusCode: 200}); len(findings) != 0 {
		t.Fatalf("false positives: %+v", findings)
	}
	header.Set("Strict-Transport-Security", "max-age=0")
	header.Del("Content-Security-Policy")
	header.Set("Content-Security-Policy-Report-Only", "default-src 'none'")
	header.Set("Set-Cookie", "session=secret")
	findings := Analyze(u, &http.Response{Header: header, StatusCode: 200})
	if len(findings) != 5 {
		t.Fatalf("expected CSP, HSTS and three cookie findings: %+v", findings)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Evidence, "secret") {
			t.Fatalf("cookie value exposed: %+v", finding)
		}
	}
}
