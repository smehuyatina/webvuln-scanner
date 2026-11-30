package headers

import (
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"webvuln-scanner/internal/model"
)

func Analyze(target *url.URL, response *http.Response) []model.Finding {
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil
	}
	header := response.Header
	https := target.Scheme == "https"
	findings := []model.Finding{}
	add := func(category, severity, evidence, impact, remediation string) {
		findings = append(findings, model.Finding{
			Category: category, Severity: severity, URL: target.String(), Evidence: evidence, Impact: impact,
			Confidence: "Observed configuration", Remediation: remediation,
		})
	}
	contentType, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	if contentType == "text/html" || contentType == "application/xhtml+xml" {
		if strings.TrimSpace(header.Get("Content-Security-Policy")) == "" {
			add("Content Security Policy", "Low", "HTML response has no enforced Content-Security-Policy.",
				"If script injection exists, an enforcing policy can limit which scripts the browser runs and reduce the effect.",
				"Define a policy for trusted resource origins and deploy it as an enforcing response header.")
		}
		if strings.TrimSpace(header.Get("Referrer-Policy")) == "" {
			add("Referrer Policy", "Info", "HTML response has no explicit Referrer-Policy.",
				"Referrer details may be shared with other sites or logged by recipients, depending on the browser and navigation.",
				"Choose a referrer policy appropriate for the site's privacy requirements.")
		}
	}
	if https && !activeHSTS(header.Get("Strict-Transport-Security")) {
		add("HTTP Strict Transport Security", "Low", "HTTPS response lacks a positive HSTS max-age.",
			"Without an effective HTTPS-only policy, a network attacker could intercept or alter a visit that starts over HTTP.",
			"Add Strict-Transport-Security with a positive max-age after verifying HTTPS coverage.")
	}
	if !strings.EqualFold(strings.TrimSpace(header.Get("X-Content-Type-Options")), "nosniff") {
		add("MIME Sniffing", "Low", "X-Content-Type-Options is missing or does not specify nosniff.",
			"In some loading contexts, a browser may interpret content as a different type. If the site serves user-controlled content, that can increase the risk of script execution.",
			"Serve the correct Content-Type and set X-Content-Type-Options: nosniff.")
	}
	cookies := response.Cookies()
	for _, cookie := range cookies[:min(len(cookies), 32)] {
		if len(cookie.Name) > 128 {
			continue
		}
		label := "Set-Cookie for " + cookie.Name
		if https && !cookie.Secure {
			add("Cookie Secure", "Low", label+" lacks Secure.",
				"If a matching request uses HTTP, the browser can send this cookie without encryption. Exposure of a session cookie can allow session theft.",
				"Set Secure on cookies intended for HTTPS, especially session cookies.")
		}
		if !cookie.HttpOnly {
			add("Cookie HttpOnly", "Info", label+" lacks HttpOnly.",
				"If malicious JavaScript runs on the site, it can read cookies lacking HttpOnly. If this cookie identifies a session, that can expose it to theft.",
				"Set HttpOnly on cookies that client-side scripts do not need to read.")
		}
		if cookie.SameSite == 0 || cookie.SameSite == http.SameSiteDefaultMode {
			add("Cookie SameSite", "Info", label+" has no recognized explicit SameSite setting.",
				"Cross-site requests may include the cookie depending on browser defaults. That can increase CSRF risk when the application lacks other protections.",
				"Choose SameSite=Lax or Strict where compatible with the application's login flow.")
		}
	}
	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Runtime"} {
		if header.Get(name) != "" {
			add("Technology Disclosure", "Info", name+" is present.",
				"A header that reveals implementation details can help an attacker identify the software and narrow down relevant weaknesses.",
				"Review whether clients need this response header and omit unnecessary implementation details.")
		}
	}
	return findings
}

func activeHSTS(value string) bool {
	for directive := range strings.SplitSeq(value, ";") {
		name, raw, ok := strings.Cut(strings.TrimSpace(directive), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "max-age") {
			age, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(raw), `"`), 10, 64)
			return err == nil && age > 0
		}
	}
	return false
}

// Review adds checks for standalone website and browser-capture reports.
func Review(target *url.URL, response *http.Response) []model.Finding {
	findings := Analyze(target, response)
	contentType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if findings == nil || (contentType != "text/html" && contentType != "application/xhtml+xml") {
		return findings
	}
	options := response.Header.Values("X-Frame-Options")
	if len(options) == 1 {
		option := strings.ToUpper(strings.TrimSpace(options[0]))
		if option == "DENY" || option == "SAMEORIGIN" {
			return findings
		}
	}
	for _, policy := range response.Header.Values("Content-Security-Policy") {
		for directive := range strings.FieldsFuncSeq(policy, func(r rune) bool { return r == ';' || r == ',' }) {
			fields := strings.Fields(directive)
			if len(fields) > 1 && strings.EqualFold(fields[0], "frame-ancestors") {
				return findings
			}
		}
	}
	return append(findings, model.Finding{
		Category: "Framing Protection", Severity: "Low", URL: target.String(),
		Evidence:    "HTML response has no frame-ancestors directive or recognized X-Frame-Options header.",
		Impact:      "Another website may be able to embed this page and mislead users into interacting with it.",
		Confidence:  "Observed configuration",
		Remediation: "Set Content-Security-Policy frame-ancestors to explicitly allow only intended embedding origins.",
	})
}
