package web

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const incidentSearchURL = "https://api.search.brave.com/res/v1/web/search"

func incidentSearchKey() string {
	if key := strings.TrimSpace(os.Getenv("WEBVULN_BRAVE_SEARCH_KEY")); key != "" {
		return key
	}
	path := os.Getenv("WEBVULN_BRAVE_KEY_FILE")
	if path == "" {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return ""
	}
	value, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(value) > 4096 {
		return ""
	}
	return strings.TrimSpace(string(value))
}

var incidentHeadline = regexp.MustCompile(`(?i)\b(data breach|security incident|cyber incident|cybersecurity incident|ransomware|data security incident|unauthorized access)\b`)

type incidentPublication struct {
	Title     string `json:"title"`
	SourceURL string `json:"source_url"`
	PageDate  string `json:"page_date,omitempty"`
}

type incidentReference struct {
	Title     string `json:"title"`
	SourceURL string `json:"source_url"`
	Published string `json:"published"`
	Summary   string `json:"summary"`
}

func officialIncidentReferences(host string, start, end time.Time) (references []incidentReference, outsidePeriod bool) {
	var reference incidentReference
	switch host {
	case "cloudflare.com", "blog.cloudflare.com":
		reference = incidentReference{
			Title:     "Cloudflare: Thanksgiving 2023 security incident",
			SourceURL: "https://blog.cloudflare.com/thanksgiving-2023-security-incident/",
			Published: "2024-02-01",
			Summary:   "Cloudflare reported unauthorized access to an internal Atlassian server in November 2023. It reported no impact to customer data or services.",
		}
	case "okta.com", "sec.okta.com":
		reference = incidentReference{
			Title:     "Okta: October Customer Support Security Incident",
			SourceURL: "https://sec.okta.com/articles/october-security-incident-recommended-actions/",
			Published: "2023-11-29",
			Summary:   "Okta reported that an attacker accessed its support system and downloaded a report containing support users’ names and email addresses.",
		}
	default:
		return nil, false
	}
	if reference.Published > end.Format(time.DateOnly) ||
		(!start.IsZero() && reference.Published < start.Format(time.DateOnly)) {
		return nil, true
	}
	return []incidentReference{reference}, false
}

func publicationDate(value string) string {
	if len(value) >= len(time.DateOnly) {
		if date, err := time.Parse(time.DateOnly, value[:len(time.DateOnly)]); err == nil {
			return date.Format(time.DateOnly)
		}
	}
	return ""
}

func queryIncidentPublications(ctx context.Context, client *http.Client, key, host string, start, end time.Time) ([]incidentPublication, string) {
	if key == "" {
		return nil, "not_configured"
	}
	query := url.Values{
		"q":     {"site:" + host + ` ("security incident" OR "data breach" OR ransomware OR "unauthorized access")`},
		"count": {"10"}, "result_filter": {"web"}, "text_decorations": {"false"},
	}
	if !start.IsZero() {
		query.Set("freshness", start.Format(time.DateOnly)+"to"+end.Format(time.DateOnly))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, incidentSearchURL+"?"+query.Encode(), nil)
	if err != nil {
		return nil, "unavailable"
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Subscription-Token", key)
	res, err := client.Do(req)
	if err != nil {
		return nil, "unavailable"
	}
	defer res.Body.Close()
	var result struct {
		Web struct {
			Results []struct {
				Title string `json:"title"`
				URL   string `json:"url"`
				Age   string `json:"page_age"`
			} `json:"results"`
		} `json:"web"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 512*1024)).Decode(&result) != nil {
		return nil, "unavailable"
	}
	var entries []incidentPublication
	seen := map[string]bool{}
	for _, hit := range result.Web.Results {
		source, err := url.Parse(hit.URL)
		if err != nil || source.Scheme != "https" || source.User != nil || source.Port() != "" || len(hit.URL) > 1024 {
			continue
		}
		name := strings.ToLower(source.Hostname())
		if name != host && !strings.HasSuffix(name, "."+host) {
			continue
		}
		title := strings.Join(strings.Fields(html.UnescapeString(hit.Title)), " ")
		if !incidentHeadline.MatchString(title) || utf8.RuneCountInString(title) > 220 {
			continue
		}
		date := publicationDate(hit.Age)
		if !start.IsZero() && (date == "" || date < start.Format(time.DateOnly) || date > end.Format(time.DateOnly)) {
			continue
		}
		source.RawQuery, source.Fragment, source.ForceQuery = "", "", false
		link := source.String()
		if !seen[link] {
			seen[link] = true
			entries = append(entries, incidentPublication{title, link, date})
		}
	}
	slices.SortStableFunc(entries, func(a, b incidentPublication) int { return strings.Compare(b.PageDate, a.PageDate) })
	return entries[:min(len(entries), 5)], "complete"
}
