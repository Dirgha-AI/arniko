package config

import (
	"net/http"
	"os"
)

// Show returns the configuration file the operator asked for.
func Show(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, err := os.ReadFile("/etc/relay/" + name)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}
