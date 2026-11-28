package config

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Show returns the configuration file the operator asked for, from /etc/relay.
func Show(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	full := filepath.Join("/etc/relay", name)
	if !strings.HasPrefix(full, "/etc/relay/") {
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
