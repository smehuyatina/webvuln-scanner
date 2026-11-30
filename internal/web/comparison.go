package web

import (
	"time"

	"webvuln-scanner/internal/model"
	"webvuln-scanner/internal/report"
)

type comparisonScan struct {
	ID       string         `json:"id"`
	Started  time.Time      `json:"started"`
	Finished *time.Time     `json:"finished,omitempty"`
	Settings model.Settings `json:"settings"`
}

type comparisonCount struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

type comparisonReport struct {
	Target  string            `json:"target"`
	Earlier comparisonScan    `json:"earlier"`
	Later   comparisonScan    `json:"later"`
	Summary []comparisonCount `json:"summary"`
	Changes []report.Change   `json:"changes"`
}

func makeComparisonReport(earlier, later model.Scan, changes []report.Change) comparisonReport {
	metadata := func(scan model.Scan) comparisonScan {
		return comparisonScan{ID: scan.ID, Started: scan.Started, Finished: scan.Finished, Settings: scan.Settings}
	}
	counts := make(map[string]int)
	for _, change := range changes {
		counts[change.Kind]++
	}
	summary := make([]comparisonCount, 0, len(counts))
	for _, kind := range []string{
		report.NewlyObserved, report.StillObserved, report.NoLongerObserved, report.InsufficientEvidence,
	} {
		summary = append(summary, comparisonCount{Kind: kind, Count: counts[kind]})
	}
	return comparisonReport{
		Target: later.Settings.Target, Earlier: metadata(earlier), Later: metadata(later),
		Summary: summary, Changes: changes,
	}
}
