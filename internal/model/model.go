package model

import "time"

type Settings struct {
	Target            string `json:"target"`
	Ports             []int  `json:"ports"`
	Resolver          string `json:"resolver"`
	Depth             int    `json:"depth"`
	MaxRequests       int    `json:"max_requests"`
	RequestsPerSecond int    `json:"requests_per_second"`
}

type TLS struct {
	Version string    `json:"version,omitempty"`
	Subject string    `json:"subject,omitempty"`
	Issuer  string    `json:"issuer,omitempty"`
	Expires time.Time `json:"expires,omitempty"`
}

type TCP struct {
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Protocol  string  `json:"protocol"`
	Connected bool    `json:"connected"`
	LatencyMS float64 `json:"latency_ms"`
	Error     string  `json:"error,omitempty"`
	TLSError  string  `json:"tls_error,omitempty"`
	TLS       *TLS    `json:"tls,omitempty"`
}

type DNS struct {
	Resolver  string   `json:"resolver"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	ID        uint16   `json:"id"`
	Code      string   `json:"code,omitempty"`
	Addresses []string `json:"addresses"`
	LatencyMS float64  `json:"latency_ms"`
	Error     string   `json:"error,omitempty"`
}

const (
	CoverageHeadersAnalyzed  = "Headers analyzed"
	CoverageRedirect         = "Redirect"
	CoverageRedirectBlocked  = "Redirect blocked"
	CoverageHTTPStatus       = "HTTP status excluded"
	CoverageRequestFailed    = "Request failed"
	CoverageFormOnly         = "Form only"
	CoverageDepthLimit       = "Depth limit"
	CoverageNavigationPolicy = "Navigation policy"
	CoverageRequestLimit     = "Request limit"
	CoverageInterrupted      = "Scan interrupted"
)

type Endpoint struct {
	URL               string   `json:"url"`
	Method            string   `json:"method"`
	Parameters        []string `json:"parameters"`
	Status            int      `json:"status,omitempty"`
	HTTPProtocol      string   `json:"http_protocol,omitempty"`
	ResponseHeadersMS float64  `json:"response_headers_ms,omitempty"`
	Coverage          string   `json:"coverage,omitempty"`
	ContentType       string   `json:"content_type,omitempty"`
	Kind              string   `json:"kind"`
	Depth             int      `json:"depth"`
	Error             string   `json:"error,omitempty"`
}

type Finding struct {
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	URL         string `json:"url"`
	Evidence    string `json:"evidence"`
	Impact      string `json:"impact,omitempty"`
	Confidence  string `json:"confidence"`
	Remediation string `json:"remediation"`
}

type Scan struct {
	ID           string     `json:"id"`
	Settings     Settings   `json:"settings"`
	Status       string     `json:"status"`
	Stage        string     `json:"stage"`
	Started      time.Time  `json:"started"`
	Finished     *time.Time `json:"finished,omitempty"`
	Error        string     `json:"error,omitempty"`
	HTTPRequests *int       `json:"http_requests,omitempty"`
	TCP          []TCP      `json:"tcp"`
	DNS          []DNS      `json:"dns"`
	Endpoints    []Endpoint `json:"endpoints"`
	Findings     []Finding  `json:"findings"`
}
