package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"os"

	"webvuln-scanner/internal/model"
	"webvuln-scanner/internal/report"
	"webvuln-scanner/internal/scan"
)

//go:embed templates/*.html static/*
var assets embed.FS

var templates = template.Must(template.ParseFS(assets, "templates/*.html"))

type DemoSettings struct {
	Target   string `json:"target"`
	Resolver string `json:"resolver"`
}

func Handler(manager *scan.Manager, store report.Store, expectedHost string) http.Handler {
	return HandlerWithDemo(manager, store, expectedHost, nil)
}

func HandlerWithDemo(manager *scan.Manager, store report.Store, expectedHost string, demo *DemoSettings) http.Handler {
	mux := http.NewServeMux()
	static, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		render(w, "index.html", demo != nil)
	})
	if demo != nil {
		mux.HandleFunc("GET /api/demo-settings", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, demo)
		})
	}
	mux.HandleFunc("POST /api/header-review", reviewHeaders)
	mux.HandleFunc("POST /api/header-review/fetch", fetchHeaders(headerFetchClient(dialPublicReview)))
	assistant := newManagementAI(os.Getenv("WEBVULN_OLLAMA_MODEL"))
	if keyFile := os.Getenv("WEBVULN_LLAMA_KEY_FILE"); keyFile != "" {
		assistant = newLlamaManagementAI(keyFile)
	}
	mux.HandleFunc("POST /api/advisories", publicationSearch(headerFetchClient(dialPublicReview), assistant, incidentSearchKey()))
	mux.HandleFunc("GET /api/management/ai", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"configured": assistant.available()})
	})
	mux.HandleFunc("POST /api/management/ai", assistant.handle)
	mux.HandleFunc("GET /api/current", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, manager.Current())
	})
	mux.HandleFunc("GET /api/scans", func(w http.ResponseWriter, r *http.Request) {
		list, err := store.List()
		if err != nil {
			fail(w, http.StatusInternalServerError, "Could not load scan history.")
			return
		}
		writeJSON(w, http.StatusOK, list)
	})
	mux.HandleFunc("POST /api/scans", func(w http.ResponseWriter, r *http.Request) {
		var settings model.Settings
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&settings); err != nil || decoder.Decode(new(any)) != io.EOF {
			fail(w, http.StatusBadRequest, "Invalid scan settings.")
			return
		}
		result, err := manager.Start(settings)
		switch {
		case errors.Is(err, scan.ErrBusy):
			fail(w, http.StatusConflict, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, http.StatusAccepted, result)
		}
	})
	mux.HandleFunc("POST /api/scans/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		if !manager.Cancel(r.PathValue("id")) {
			fail(w, http.StatusConflict, "This scan is no longer running.")
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	load := func(w http.ResponseWriter, id string) (model.Scan, bool) {
		result, err := store.Get(id)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			fail(w, http.StatusNotFound, "Report not found.")
		case err != nil:
			fail(w, http.StatusInternalServerError, "Could not read report.")
		default:
			return result, true
		}
		return model.Scan{}, false
	}
	mux.HandleFunc("GET /api/scans/{id}", func(w http.ResponseWriter, r *http.Request) {
		if result, ok := load(w, r.PathValue("id")); ok {
			writeJSON(w, http.StatusOK, result)
		}
	})
	loadComparison := func(w http.ResponseWriter, r *http.Request) (comparisonReport, bool) {
		baseline := r.URL.Query().Get("baseline")
		if baseline == "" {
			fail(w, http.StatusBadRequest, "Select an earlier scan.")
			return comparisonReport{}, false
		}
		later, ok := load(w, r.PathValue("id"))
		if !ok {
			return comparisonReport{}, false
		}
		earlier, ok := load(w, baseline)
		if !ok {
			return comparisonReport{}, false
		}
		changes, err := report.Compare(earlier, later)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return comparisonReport{}, false
		}
		return makeComparisonReport(earlier, later, changes), true
	}
	mux.HandleFunc("GET /api/scans/{id}/compare", func(w http.ResponseWriter, r *http.Request) {
		if comparison, ok := loadComparison(w, r); ok {
			writeJSON(w, http.StatusOK, comparison.Changes)
		}
	})
	mux.HandleFunc("GET /api/scans/{id}/compare/{format}", func(w http.ResponseWriter, r *http.Request) {
		format := r.PathValue("format")
		if format != "json" && format != "html" {
			http.NotFound(w, r)
			return
		}
		comparison, ok := loadComparison(w, r)
		if !ok {
			return
		}
		filename := "webvuln-compare-" + r.PathValue("id") + "-from-" + r.URL.Query().Get("baseline")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+"."+format+`"`)
		if format == "html" {
			render(w, "comparison.html", comparison)
			return
		}
		writeJSON(w, http.StatusOK, comparison)
	})
	mux.HandleFunc("GET /api/scans/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		if result, ok := load(w, r.PathValue("id")); ok {
			w.Header().Set("Content-Disposition", `attachment; filename="webvuln-`+r.PathValue("id")+`.json"`)
			writeJSON(w, http.StatusOK, result)
		}
	})
	mux.HandleFunc("GET /api/scans/{id}/html", func(w http.ResponseWriter, r *http.Request) {
		if result, ok := load(w, r.PathValue("id")); ok {
			w.Header().Set("Content-Disposition", `attachment; filename="webvuln-`+r.PathValue("id")+`.html"`)
			render(w, "report.html", result)
		}
	})
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			http.Error(w, "Open the dashboard at "+expectedHost+".", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		protected.ServeHTTP(w, r)
	})
}

func render(w http.ResponseWriter, name string, data any) {
	var buffer bytes.Buffer
	if err := templates.ExecuteTemplate(&buffer, name, data); err != nil {
		http.Error(w, "Could not render page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buffer.Bytes())
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
