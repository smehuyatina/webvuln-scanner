package crawler

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"
	"webvuln-scanner/internal/headers"
	"webvuln-scanner/internal/model"
	"webvuln-scanner/internal/scope"
)

const (
	maxBody       = 512 * 1024
	maxEndpoints  = 250
	maxParameters = 40
)

type inventory struct {
	origin    *url.URL
	settings  model.Settings
	endpoints []model.Endpoint
	findings  []model.Finding
	queue     []int
	known     map[string]int
}

func Run(ctx context.Context, root *url.URL, settings model.Settings, onRequest func(int)) ([]model.Endpoint, []model.Finding) {
	inv := inventory{
		origin: root, settings: settings, known: make(map[string]int),
		endpoints: []model.Endpoint{}, findings: []model.Finding{},
	}
	inv.add(root, "GET", "Page", 0, nil)
	client := scope.Client()
	interval := time.Second / time.Duration(settings.RequestsPerSecond)
	next := time.Now()
	for requests := 0; requests < settings.MaxRequests && len(inv.queue) > 0; requests++ {
		if err := wait(ctx, next); err != nil {
			break
		}
		index := inv.queue[0]
		inv.queue = inv.queue[1:]
		next = time.Now().Add(interval)
		inv.fetch(ctx, client, index)
		if onRequest != nil {
			onRequest(requests + 1)
		}
	}
	skipped := model.CoverageRequestLimit
	if ctx.Err() != nil {
		skipped = model.CoverageInterrupted
	}
	for _, index := range inv.queue {
		inv.endpoints[index].Coverage = skipped
	}
	return inv.endpoints, inv.findings
}

func wait(ctx context.Context, next time.Time) error {
	timer := time.NewTimer(time.Until(next))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func (inv *inventory) add(raw *url.URL, method, kind string, depth int, inputs []string) {
	target, err := scope.Normalize(raw)
	if err != nil || !scope.SameOrigin(target, inv.origin) || len(target.EscapedPath()) > 2048 {
		return
	}
	params := append([]string{}, inputs...)
	for name := range target.Query() {
		params = append(params, name)
	}
	target.RawQuery, target.ForceQuery = "", false
	key := kind + "|" + method + "|" + target.String()
	if index, found := inv.known[key]; found {
		entry := &inv.endpoints[index]
		entry.Parameters = parameterNames(append(entry.Parameters, params...))
		if depth < entry.Depth {
			entry.Depth = depth
			if entry.Coverage == model.CoverageDepthLimit {
				inv.schedule(target, index)
			}
		}
		return
	}
	if len(inv.endpoints) >= maxEndpoints {
		return
	}
	index := len(inv.endpoints)
	inv.known[key] = index
	inv.endpoints = append(inv.endpoints, model.Endpoint{
		URL: target.String(), Method: method, Parameters: parameterNames(params),
		Kind: kind, Depth: depth,
	})
	inv.schedule(target, index)
}

func (inv *inventory) schedule(target *url.URL, index int) {
	entry := &inv.endpoints[index]
	switch {
	case entry.Kind == "Form":
		entry.Coverage = model.CoverageFormOnly
	case !scope.Navigable(target):
		entry.Coverage = model.CoverageNavigationPolicy
	case entry.Depth > inv.settings.Depth:
		entry.Coverage = model.CoverageDepthLimit
	default:
		entry.Coverage = ""
		inv.queue = append(inv.queue, index)
	}
}

func parameterNames(names []string) []string {
	names = slices.DeleteFunc(names, func(name string) bool { return name == "" || len(name) > 128 })
	slices.Sort(names)
	names = slices.Compact(names)
	return names[:min(len(names), maxParameters)]
}

func (inv *inventory) fetch(ctx context.Context, client *http.Client, index int) {
	entry := &inv.endpoints[index]
	entry.Coverage = model.CoverageRequestFailed
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, entry.URL, nil)
	if err != nil {
		entry.Error = err.Error()
		return
	}
	request.Header.Set("User-Agent", "WebVuln-Scanner/1.0 (local configuration audit)")
	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		entry.Error = err.Error()
		return
	}
	defer response.Body.Close()
	entry.Status = response.StatusCode
	entry.HTTPProtocol = response.Proto
	entry.ResponseHeadersMS = float64(time.Since(started)) / float64(time.Millisecond)
	entry.ContentType, _, _ = mime.ParseMediaType(response.Header.Get("Content-Type"))
	entry.Coverage = model.CoverageHTTPStatus
	switch response.StatusCode {
	case 301, 302, 303, 307, 308:
		entry.Coverage = model.CoverageRedirectBlocked
		location, err := response.Location()
		if err != nil {
			entry.Error = "Invalid or missing redirect location."
			return
		}
		target, err := scope.Normalize(location)
		if err != nil || !scope.SameOrigin(target, inv.origin) || !scope.Navigable(target) || target.RawQuery != "" {
			entry.Error = "Redirect blocked by navigation policy."
			return
		}
		entry.Coverage = model.CoverageRedirect
		inv.add(target, "GET", "Page", entry.Depth+1, nil)
		return
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return
	}
	entry.Coverage = model.CoverageHeadersAnalyzed
	inv.findings = append(inv.findings, headers.Analyze(request.URL, response)...)
	if entry.ContentType != "text/html" {
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		entry.Error = err.Error()
		return
	}
	if len(body) > maxBody {
		entry.Error = fmt.Sprintf("HTML exceeds the %d-byte inspection limit.", maxBody)
		return
	}
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		entry.Error = err.Error()
		return
	}
	base := request.URL
	for node := range doc.Descendants() {
		if node.Type == html.ElementNode && node.Data == "base" {
			if href := attr(node, "href"); href != "" {
				if parsed, err := request.URL.Parse(href); err == nil {
					base = parsed
				}
				break
			}
		}
	}
	depth := entry.Depth
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		switch node.Data {
		case "a", "area":
			if node.Data == "a" && hasAttr(node, "download") {
				continue
			}
			href := attr(node, "href")
			if href == "" || strings.HasPrefix(href, "#") {
				continue
			}
			if target, err := base.Parse(href); err == nil {
				inv.add(target, "GET", "Page", depth+1, nil)
			}
		case "form":
			target := request.URL
			if action := attr(node, "action"); action != "" {
				target, err = base.Parse(action)
				if err != nil {
					continue
				}
			}
			method := strings.ToUpper(attr(node, "method"))
			if method == "DIALOG" {
				continue
			}
			if method != "POST" {
				method = "GET"
			}
			var names []string
			for field := range node.Descendants() {
				switch field.Data {
				case "input", "textarea", "select", "button":
					if field.Type == html.ElementNode {
						names = append(names, attr(field, "name"))
					}
				}
			}
			inv.add(target, method, "Form", depth, names)
		}
	}
}

func attr(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Namespace == "" && attribute.Key == name {
			return strings.TrimSpace(attribute.Val)
		}
	}
	return ""
}

func hasAttr(node *html.Node, name string) bool {
	return slices.ContainsFunc(node.Attr, func(attribute html.Attribute) bool {
		return attribute.Namespace == "" && attribute.Key == name
	})
}
