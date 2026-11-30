package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const nvdAdvisoriesURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
const nvdSearchLimit = "5"

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
var domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type advisory struct {
	ID             string        `json:"id"`
	Description    string        `json:"description"`
	SourceURL      string        `json:"source_url"`
	Rating         *advisoryCVSS `json:"cvss,omitempty"`
	Products       []string      `json:"affected_products,omitempty"`
	Published      string        `json:"published,omitempty"`
	KnownExploited string        `json:"known_exploited_since,omitempty"`
}

type advisoryCVSS struct {
	Score     float64 `json:"score"`
	Severity  string  `json:"severity"`
	Version   string  `json:"version"`
	Publisher string  `json:"publisher,omitempty"`
}

type nvdMetric struct {
	Source string `json:"source"`
	Type   string `json:"type"`
	Data   struct {
		BaseScore    *float64 `json:"baseScore"`
		BaseSeverity string   `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

func cvssPublisher(source string) string {
	switch strings.ToLower(source) {
	case "nvd@nist.gov":
		return "NIST NVD"
	case "security-advisories@github.com":
		return "GitHub"
	case "134c704f-9b21-4f2e-91b3-4a467353bcc0":
		return "CISA-ADP"
	case "":
		return ""
	default:
		return "External contributor listed by NVD"
	}
}

func publishedCVSS(metrics map[string][]nvdMetric) *advisoryCVSS {
	versions := []struct{ key, version string }{
		{"cvssMetricV40", "4.0"}, {"cvssMetricV31", "3.1"},
		{"cvssMetricV30", "3.0"}, {"cvssMetricV2", "2.0"},
	}
	for _, version := range versions {
		var secondary *advisoryCVSS
		for _, metric := range metrics[version.key] {
			if metric.Data.BaseScore == nil || *metric.Data.BaseScore < 0 || *metric.Data.BaseScore > 10 {
				continue
			}
			severity := metric.Data.BaseSeverity
			if severity == "" {
				severity = metric.BaseSeverity
			}
			switch strings.ToUpper(severity) {
			case "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL":
				severity = strings.ToUpper(severity[:1]) + strings.ToLower(severity[1:])
			default:
				continue
			}
			rating := &advisoryCVSS{Score: *metric.Data.BaseScore, Severity: severity, Version: version.version, Publisher: cvssPublisher(metric.Source)}
			if metric.Type == "Primary" {
				return rating
			}
			if secondary == nil {
				secondary = rating
			}
		}
		if secondary != nil {
			return secondary
		}
	}
	return nil
}

type advisoryResult struct {
	Term                    string                `json:"term"`
	Basis                   string                `json:"basis"`
	Status                  string                `json:"status"`
	Records                 []advisory            `json:"records"`
	Period                  string                `json:"period,omitempty"`
	Incidents               []incidentPublication `json:"incidents,omitempty"`
	IncidentStatus          string                `json:"incident_status,omitempty"`
	IncidentReferences      []incidentReference   `json:"incident_references,omitempty"`
	ReferencesOutsidePeriod bool                  `json:"incident_references_outside_period,omitempty"`
	Explanation             string                `json:"ai_explanation,omitempty"`
	AIStatus                string                `json:"ai_status,omitempty"`
}

func advisoryTerm(host string) (string, string) {
	switch host {
	case "juice-shop.herokuapp.com":
		return "Juice Shop", "Known demo project name"
	case "about.gitlab.com", "gitlab.com":
		return "GitLab", "Recognized product name"
	case "jenkins.io", "www.jenkins.io":
		return "Jenkins", "Recognized product name"
	}
	return host, "Hostname keyword"
}

func publicationSearch(client *http.Client, assistant *managementAI, searchKey string) http.HandlerFunc {
	slot := make(chan struct{}, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Host   string `json:"host"`
			Period string `json:"period"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
			fail(w, http.StatusBadRequest, "Invalid advisory search input.")
			return
		}
		host := strings.ToLower(strings.TrimSuffix(input.Host, "."))
		end := time.Now().UTC().Truncate(time.Millisecond)
		start, valid := publicationStart(input.Period, end)
		if !valid {
			fail(w, http.StatusBadRequest, "Choose a supported publication period.")
			return
		}
		result := advisoryResult{Records: []advisory{}, Period: input.Period}
		_, ipErr := netip.ParseAddr(host)
		if len(host) > 253 || ipErr == nil || !domainPattern.MatchString(host) || !advisoryPublicDomain(host) {
			result.Status = "skipped"
			writeJSON(w, http.StatusOK, result)
			return
		}
		result.Term, result.Basis = advisoryTerm(host)
		result.IncidentReferences, result.ReferencesOutsidePeriod = officialIncidentReferences(host, start, end)
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			result.Status = "unavailable"
			writeJSON(w, http.StatusOK, result)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		type incidentsResult struct {
			entries []incidentPublication
			status  string
		}
		incidentDone := make(chan incidentsResult, 1)
		go func() {
			incidents, status := queryIncidentPublications(ctx, client, searchKey, host, start, end)
			incidentDone <- incidentsResult{incidents, status}
		}()
		result.Records, result.Status = queryPublicationPeriod(ctx, client, result.Term, start, end)
		incident := <-incidentDone
		result.Incidents, result.IncidentStatus = incident.entries, incident.status
		if assistant != nil && (len(result.Records) > 0 || len(result.Incidents) > 0 || len(result.IncidentReferences) > 0) {
			result.Explanation, result.AIStatus = assistant.explainPublications(r.Context(), result)
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func advisoryPublicDomain(host string) bool {
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".test", ".example", ".invalid", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return host != "home.arpa"
}

func publicationStart(period string, end time.Time) (time.Time, bool) {
	var months int
	switch period {
	case "", "all":
		return time.Time{}, true
	case "month":
		months = 1
	case "half-year":
		months = 6
	case "year":
		months = 12
	default:
		return time.Time{}, false
	}
	first := time.Date(end.Year(), end.Month()-time.Month(months), 1, end.Hour(), end.Minute(), end.Second(), end.Nanosecond(), time.UTC)
	lastDay := first.AddDate(0, 1, -1).Day()
	return first.AddDate(0, 0, min(end.Day(), lastDay)-1), true
}

func queryPublicationPeriod(ctx context.Context, client *http.Client, term string, start, end time.Time) ([]advisory, string) {
	records := []advisory{}
	seen := map[string]bool{}
	status := "complete"
	successful := false
	for {
		from := start
		if !start.IsZero() && end.Sub(start) > 119*24*time.Hour {
			from = end.AddDate(0, 0, -119)
		}
		page, total, err := queryNVD(ctx, client, term, from, end, 0)
		if err == nil && total > 5 {
			page, _, err = queryNVD(ctx, client, term, from, end, total-5)
		}
		if err != nil {
			status = "partial"
		} else {
			successful = true
			for _, item := range slices.Backward(page) {
				if !seen[item.ID] && len(records) < 5 {
					records = append(records, item)
					seen[item.ID] = true
				}
			}
		}
		if from.Equal(start) || len(records) >= 5 || ctx.Err() != nil {
			break
		}
		end = from.Add(-time.Millisecond)
	}
	if !successful {
		status = "unavailable"
	}
	return records, status
}

func queryNVD(ctx context.Context, client *http.Client, term string, start, end time.Time, offset int) ([]advisory, int, error) {
	query := url.Values{"keywordSearch": {term}, "keywordExactMatch": {""}, "resultsPerPage": {nvdSearchLimit}}
	if !start.IsZero() {
		query.Set("pubStartDate", start.Format("2006-01-02T15:04:05.000Z"))
		query.Set("pubEndDate", end.Format("2006-01-02T15:04:05.000Z"))
	}
	if offset > 0 {
		query.Set("startIndex", fmt.Sprint(offset))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, nvdAdvisoriesURL+"?"+query.Encode(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("NVD HTTP %d", resp.StatusCode)
	}
	const limit = 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil, 0, fmt.Errorf("NVD response could not be read within the size limit")
	}
	var response struct {
		Total           int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				Published      string                 `json:"published"`
				KnownExploited string                 `json:"cisaExploitAdd"`
				ID             string                 `json:"id"`
				Status         string                 `json:"vulnStatus"`
				Metrics        map[string][]nvdMetric `json:"metrics"`
				Affected       []struct {
					Products []struct {
						Product string `json:"product"`
						Package string `json:"packageName"`
					} `json:"affectedData"`
				} `json:"affected"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &response); err != nil || response.Vulnerabilities == nil {
		return nil, 0, fmt.Errorf("Invalid NVD response")
	}
	records := []advisory{}
	seen := map[string]bool{}
	for _, item := range response.Vulnerabilities {
		cve := item.CVE
		if !cveIDPattern.MatchString(cve.ID) || strings.EqualFold(cve.Status, "Rejected") || seen[cve.ID] {
			continue
		}
		published := publicationDate(cve.Published)
		if !start.IsZero() && (published == "" || published < start.Format(time.DateOnly) || published > end.Format(time.DateOnly)) {
			continue
		}
		seen[cve.ID] = true
		description := "NVD returned this record for the search term. Open the source for its affected products, versions and remediation."
		for _, weakness := range cve.Weaknesses {
			for _, classification := range weakness.Description {
				if label := advisoryWeaknesses[classification.Value]; label != "" {
					description = "NVD classification: " + label + " (" + classification.Value + "). Check the source for affected versions and fixes."
					break
				}
			}
			if strings.HasPrefix(description, "NVD classification:") {
				break
			}
		}
		var products []string
		for _, group := range cve.Affected {
			for _, product := range group.Products {
				name := strings.TrimSpace(product.Product)
				if name == "" || strings.EqualFold(name, "n/a") {
					name = strings.TrimSpace(product.Package)
				}
				if name == "" || strings.EqualFold(name, "n/a") || len(name) > 96 || slices.Contains(products, name) {
					continue
				}
				if len(products) < 3 {
					products = append(products, name)
				}
			}
		}
		records = append(records, advisory{ID: cve.ID, Description: description, SourceURL: "https://nvd.nist.gov/vuln/detail/" + cve.ID, Rating: publishedCVSS(cve.Metrics), Products: products, Published: published, KnownExploited: publicationDate(cve.KnownExploited)})
		if len(records) == 5 {
			break
		}
	}
	return records, response.Total, nil
}

var advisoryWeaknesses = map[string]string{
	"CWE-22":  "Path traversal",
	"CWE-79":  "Cross-site scripting",
	"CWE-89":  "SQL injection",
	"CWE-200": "Exposure of sensitive information",
	"CWE-287": "Improper authentication",
	"CWE-352": "Cross-site request forgery",
	"CWE-434": "Unrestricted file upload",
	"CWE-601": "Open redirect",
	"CWE-639": "Authorization bypass through a user-controlled key",
	"CWE-862": "Missing authorization",
	"CWE-918": "Server-side request forgery",
}
