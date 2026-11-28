package jobs

import (
	"encoding/json"
	"net/http"
)

type Job struct {
	Name string `json:"name"`
}

// Submit decodes the job the caller posted into a declared type.
func Submit(w http.ResponseWriter, r *http.Request) {
	var job Job
	if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Write([]byte(job.Name))
}
