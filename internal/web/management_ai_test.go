package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagementAssistantBoundsWhatReachesModel(t *testing.T) {
	payloads := make(chan map[string]any, 3)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		payloads <- payload
		writeJSON(w, http.StatusOK, map[string]any{
			"response": `{"summary":"A browser safeguard was absent.","priorities":"Enable an enforcing policy.","risks":{"Content Security Policy":"If script injection exists, fewer browser safeguards may limit it."}}`,
			"done":     true, "done_reason": "stop",
		})
	}))
	defer model.Close()

	ai := newManagementAI("test-local")
	ai.endpoint = model.URL
	for _, invalid := range []string{
		`[{"category":"Content Security Policy","count":1,"url":"https://example.invalid/private"}]`,
		`[{"category":"Cookie named user_session","count":1}]`,
		`[{"category":"Content Security Policy","count":1},{"category":"Content Security Policy","count":2}]`,
	} {
		rec := httptest.NewRecorder()
		ai.handle(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(invalid)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid input: HTTP %d, want 400", rec.Code)
		}
	}
	const valid = `[{"category":"Content Security Policy","count":2}]`
	rec := httptest.NewRecorder()
	ai.handle(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(valid)))
	var draft managementDraft
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &draft) != nil || draft.Risks["Content Security Policy"] == "" {
		t.Fatalf("valid input: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if len(payloads) != 1 {
		t.Fatalf("got %d model requests, want 1", len(payloads))
	}
	got := <-payloads
	prompt, _ := got["prompt"].(string)
	if got["stream"] != false || !strings.Contains(prompt, managementCategories["Content Security Policy"]) ||
		strings.Contains(prompt, "count") || strings.Contains(prompt, "Cookie Secure") {
		t.Fatalf("unexpected model request: %v", got)
	}
}

func TestManagementAssistantRejectsMismatchedDraft(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"response": `{"summary":"Unexpected observation.","priorities":"Check the configuration.","risks":{"Unrelated finding":"Speculation."}}`,
			"done":     true,
		})
	}))
	defer model.Close()
	ai := newManagementAI("test-local")
	ai.endpoint = model.URL
	rec := httptest.NewRecorder()
	ai.handle(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`[{"category":"MIME Sniffing","count":1}]`)))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "still ready to download") {
		t.Fatalf("HTTP %d %s", rec.Code, rec.Body.String())
	}
}

func TestManagementAssistantSupportsLocalApplicationFindings(t *testing.T) {
	categories := []string{"Directory Listing", "Database Error Disclosure", "SQL Injection", "Open Redirect"}
	risks := map[string]string{}
	rows := []managementObservation{}
	for _, category := range categories {
		risks[category] = managementCategories[category]
		rows = append(rows, managementObservation{Category: category, Count: 1})
	}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Prompt string `json:"prompt"`
			System string `json:"system"`
			Format struct {
				Properties json.RawMessage `json:"properties"`
			} `json:"format"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		for _, category := range categories {
			if !strings.Contains(payload.Prompt, managementCategories[category]) {
				t.Errorf("missing scanner-owned note for %s", category)
			}
		}
		if !strings.Contains(payload.System, "Local training application results do not describe a public website") {
			t.Error("local lab scope was not preserved in model instructions")
		}
		// llama.cpp generates fields in schema order. Keep that order consistent
		// with the prompt, and bound each string so larger briefs finish in time.
		raw := string(payload.Format.Properties)
		summaryAt, prioritiesAt, risksAt := strings.Index(raw, `"summary":`), strings.Index(raw, `"priorities":`), strings.Index(raw, `"risks":`)
		if summaryAt < 0 || prioritiesAt <= summaryAt || risksAt <= prioritiesAt {
			t.Error("schema field order disagrees with the prompt")
		}
		type stringBounds struct {
			MinLength int `json:"minLength"`
			MaxLength int `json:"maxLength"`
		}
		var properties struct {
			Summary    stringBounds `json:"summary"`
			Priorities stringBounds `json:"priorities"`
			Risks      struct {
				Properties map[string]stringBounds `json:"properties"`
				Required   []string                `json:"required"`
			} `json:"risks"`
		}
		if err := json.Unmarshal(payload.Format.Properties, &properties); err != nil {
			t.Error(err)
		}
		if properties.Summary != (stringBounds{1, 120}) || properties.Priorities != (stringBounds{1, 120}) {
			t.Error("summary and priorities must have bounded output lengths")
		}
		for _, category := range categories {
			if properties.Risks.Properties[category] != (stringBounds{1, 100}) {
				t.Errorf("unbounded risk explanation for %s", category)
			}
		}
		if strings.Join(properties.Risks.Required, ",") != "Database Error Disclosure,Directory Listing,Open Redirect,SQL Injection" {
			t.Error("risk schema must use the same alphabetical order as the prompt")
		}
		draft, err := json.Marshal(managementDraft{
			Summary:    "The local training application exposed several weaknesses.",
			Priorities: "Use parameterized queries and validate redirect destinations.",
			Risks:      risks,
		})
		if err != nil {
			t.Error(err)
		}
		writeJSON(w, http.StatusOK, map[string]any{"response": string(draft), "done": true, "done_reason": "stop"})
	}))
	defer model.Close()
	ai := newManagementAI("test-local")
	ai.endpoint = model.URL
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ai.handle(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("local application findings: HTTP %d %s", rec.Code, rec.Body.String())
	}
}

func TestManagementAssistantPublicWebsiteNotesPreserveScope(t *testing.T) {
	categories := []string{"Directory Listing", "Verbose Error Disclosure", "Mixed Content", "Insecure Form Submission"}
	rows := []managementObservation{}
	risks := map[string]string{}
	for _, category := range categories {
		rows = append(rows, managementObservation{Category: category, Count: 1})
		risks[category] = managementCategories[category]
	}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Prompt string `json:"prompt"`
			System string `json:"system"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		for _, category := range categories {
			if !strings.Contains(payload.Prompt, managementCategories[category]) {
				t.Errorf("missing bounded website note for %s", category)
			}
		}
		if strings.Contains(payload.System, "Mention the local lab") || strings.Contains(payload.Prompt, "local training") ||
			strings.Contains(payload.Prompt, "SQL Injection") || !strings.Contains(payload.System, "Do not assume a training environment") {
			t.Error("public website notes acquired a local lab scope")
		}
		draft, err := json.Marshal(managementDraft{
			Summary:    "The website responses exposed information and transport concerns.",
			Priorities: "Use HTTPS and restrict diagnostic information and directory indexes.",
			Risks:      risks,
		})
		if err != nil {
			t.Error(err)
		}
		writeJSON(w, http.StatusOK, map[string]any{"response": string(draft), "done": true, "done_reason": "stop"})
	}))
	defer model.Close()
	ai := newManagementAI("test-local")
	ai.endpoint = model.URL
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ai.handle(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("public website findings: HTTP %d %s", rec.Code, rec.Body.String())
	}
}
