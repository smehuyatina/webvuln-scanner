package web

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"webvuln-scanner/internal/headers"
	"webvuln-scanner/internal/model"
)

const maxReviewHeaders = 64 * 1024

type headerReviewInput struct {
	URL     string `json:"url"`
	Status  int    `json:"status"`
	Headers string `json:"headers"`
}

type headerReviewResult struct {
	URL      string          `json:"url"`
	Status   int             `json:"status"`
	Findings []model.Finding `json:"findings"`
}

func reviewHeaders(w http.ResponseWriter, r *http.Request) {
	var input headerReviewInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 6*maxReviewHeaders+4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "Invalid header review input.")
		return
	}
	result, err := analyzeSnapshot(input)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func analyzeSnapshot(input headerReviewInput) (headerReviewResult, error) {
	if len(input.URL) > 2048 {
		return headerReviewResult{}, errors.New("the response URL is too long")
	}
	target, err := url.Parse(strings.TrimSpace(input.URL))
	if err != nil || target.Hostname() == "" || target.User != nil ||
		(target.Scheme != "http" && target.Scheme != "https") {
		return headerReviewResult{}, errors.New("enter an HTTP or HTTPS response URL without credentials")
	}
	target.RawQuery, target.Fragment, target.RawFragment, target.ForceQuery = "", "", "", false

	header, status, err := parseHeaderSnapshot(input.Headers, input.Status)
	if err != nil {
		return headerReviewResult{}, err
	}
	// This response is constructed entirely from the pasted snapshot.
	response := &http.Response{StatusCode: status, Header: header}
	return headerReviewResult{
		URL: target.String(), Status: status, Findings: headers.Review(target, response),
	}, nil
}

func parseHeaderSnapshot(raw string, fallbackStatus int) (http.Header, int, error) {
	if len(raw) > maxReviewHeaders {
		return nil, 0, errors.New("paste at most 64 KiB of response headers")
	}
	block := strings.Trim(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	firstLine, remaining, _ := strings.Cut(block, "\n")
	status := fallbackStatus
	var statusText string
	switch {
	case strings.HasPrefix(firstLine, "HTTP/"):
		fields := strings.Fields(firstLine)
		if len(fields) < 2 {
			return nil, 0, errors.New("the pasted HTTP status line is incomplete")
		}
		statusText = fields[1]
	case strings.HasPrefix(firstLine, ":status:"):
		statusText = strings.TrimSpace(strings.TrimPrefix(firstLine, ":status:"))
		if statusText == "" {
			return nil, 0, errors.New("the pasted status field is empty")
		}
	}
	if statusText != "" {
		parsed, err := strconv.Atoi(statusText)
		if err != nil {
			return nil, 0, errors.New("the pasted HTTP status is invalid")
		}
		if status != 0 && status != parsed {
			return nil, 0, errors.New("the entered status differs from the pasted HTTP status")
		}
		status, block = parsed, remaining
	}
	if status < 200 || status >= 300 {
		return nil, 0, errors.New("use the status code from a successful 2xx response")
	}
	if block == "" || strings.Contains(block, "\n\n") {
		return nil, 0, errors.New("paste the header fields from one response")
	}
	reader := textproto.NewReader(bufio.NewReader(strings.NewReader(block + "\n\n")))
	values, err := reader.ReadMIMEHeader()
	if err != nil || len(values) == 0 {
		return nil, 0, errors.New("paste response headers with one Name: value field per line")
	}
	return http.Header(values), status, nil
}
