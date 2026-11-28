package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const reports = "/srv/reports"

// Download serves the report the query string names, from the reports directory
// only.
func Download(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("file"))
	full := filepath.Join(reports, name)
	if !strings.HasPrefix(full, reports+string(os.PathSeparator)) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}
