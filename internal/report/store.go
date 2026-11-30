package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"webvuln-scanner/internal/model"
)

var scanID = regexp.MustCompile("^[a-f0-9]{32}$")

type Store struct {
	dir string
}

func Open(dir string) (Store, error) {
	return Store{dir: dir}, os.MkdirAll(dir, 0700)
}

func (store Store) Save(scan model.Scan) error {
	if !scanID.MatchString(scan.ID) {
		return fmt.Errorf("invalid scan ID")
	}
	file, err := os.CreateTemp(store.dir, ".scan-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	writeErr := encoder.Encode(scan)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(store.dir, scan.ID+".json"))
}

func (store Store) Get(id string) (model.Scan, error) {
	var scan model.Scan
	if !scanID.MatchString(id) {
		return scan, fs.ErrNotExist
	}
	raw, err := os.ReadFile(filepath.Join(store.dir, id+".json"))
	if err != nil {
		return scan, err
	}
	return scan, json.Unmarshal(raw, &scan)
}

type Summary struct {
	ID       string `json:"id"`
	Target   string `json:"target"`
	Status   string `json:"status"`
	Started  string `json:"started"`
	Findings int    `json:"findings"`
}

func (store Store) List() ([]Summary, error) {
	files, err := os.ReadDir(store.dir)
	if err != nil {
		return nil, err
	}
	summaries := []Summary{}
	for _, file := range files {
		id, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok || !scanID.MatchString(id) || !file.Type().IsRegular() {
			continue
		}
		scan, err := store.Get(id)
		if err != nil {
			return nil, fmt.Errorf("read report %s: %w", id, err)
		}
		summaries = append(summaries, Summary{
			ID: id, Target: scan.Settings.Target, Status: scan.Status,
			Started: scan.Started.UTC().Format("2006-01-02T15:04:05.000000000Z"), Findings: len(scan.Findings),
		})
	}
	slices.SortFunc(summaries, func(a, b Summary) int {
		return strings.Compare(b.Started, a.Started)
	})
	return summaries, nil
}
