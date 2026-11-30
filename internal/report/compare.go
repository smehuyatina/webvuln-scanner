package report

import (
	"errors"

	"webvuln-scanner/internal/model"
)

const (
	NewlyObserved        = "Newly observed"
	StillObserved        = "Still observed"
	NoLongerObserved     = "No longer observed"
	InsufficientEvidence = "Insufficient evidence"
)

type Change struct {
	Kind    string        `json:"kind"`
	Finding model.Finding `json:"finding"`
}

type comparisonKey struct {
	category string
	url      string
	evidence string
}

func keyFor(finding model.Finding) comparisonKey {
	key := comparisonKey{finding.Category, finding.URL, finding.Evidence}
	if finding.Category == "TLS Handshake" {
		// Transport error text can include connection details that change on each attempt.
		key.evidence = ""
	}
	return key
}

func Compare(earlier, later model.Scan) ([]Change, error) {
	switch {
	case earlier.Status != "Completed" || later.Status != "Completed":
		return nil, errors.New("select two completed scans")
	case earlier.Settings.Target != later.Settings.Target:
		return nil, errors.New("both scans must have the same target URL")
	case earlier.ID == later.ID || !earlier.Started.Before(later.Started):
		return nil, errors.New("the baseline must be an earlier scan")
	}

	remaining := make(map[comparisonKey]int)
	for _, finding := range earlier.Findings {
		remaining[keyFor(finding)]++
	}

	changes := make([]Change, 0, len(earlier.Findings)+len(later.Findings))
	for _, finding := range later.Findings {
		key := keyFor(finding)
		kind := NewlyObserved
		if remaining[key] > 0 {
			kind = StillObserved
			remaining[key]--
		}
		changes = append(changes, Change{Kind: kind, Finding: finding})
	}

	// A discovered form, a redirect, or a failed request cannot establish
	// whether a previously observed response header issue disappeared.
	responses := make(map[string]model.Endpoint)
	for _, endpoint := range later.Endpoints {
		if endpoint.Kind == "Page" && endpoint.Status >= 200 && endpoint.Status < 300 &&
			(endpoint.Coverage == "" || endpoint.Coverage == model.CoverageHeadersAnalyzed) {
			responses[endpoint.URL] = endpoint
		}
	}
	tlsVerified := false
	for _, connection := range later.TCP {
		if connection.TLS != nil {
			tlsVerified = true
			break
		}
	}
	for _, finding := range earlier.Findings {
		key := keyFor(finding)
		if remaining[key] == 0 {
			continue
		}
		remaining[key]--
		response, rechecked := responses[finding.URL]
		switch finding.Category {
		case "TLS Handshake":
			rechecked = tlsVerified
		case "Content Security Policy", "Referrer Policy":
			if response.Coverage != "" {
				rechecked = response.ContentType == "text/html" || response.ContentType == "application/xhtml+xml"
			}
		}
		kind := InsufficientEvidence
		if rechecked {
			kind = NoLongerObserved
		}
		changes = append(changes, Change{Kind: kind, Finding: finding})
	}
	return changes, nil
}
