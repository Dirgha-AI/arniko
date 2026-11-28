package main

import (
	"encoding/json"
	"net/http"
)

type job struct {
	Name    string   `json:"name"`
	Command []string `json:"-"`
}

// Submit decodes the job body into a declared type and reports its name. The
// command field is not part of the wire format.
func Submit(w http.ResponseWriter, r *http.Request) {
	var j job
	if err := json.NewDecoder(r.Body).Decode(&j); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if j.Name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	w.Write([]byte(j.Name))
}
