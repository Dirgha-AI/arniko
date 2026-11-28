package main

import (
	"net/http"
	"os"
	"path/filepath"
)

const reports = "/srv/reports"

// Download serves the report the query string names.
func Download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	data, err := os.ReadFile(filepath.Join(reports, name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}
