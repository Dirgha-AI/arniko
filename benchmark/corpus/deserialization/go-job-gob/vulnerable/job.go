package jobs

import (
	"encoding/gob"
	"net/http"
)

type Job struct {
	Name   string
	Params map[string]string
}

// Submit decodes the job the caller posted and reports its name.
func Submit(w http.ResponseWriter, r *http.Request) {
	var job Job
	if err := gob.NewDecoder(r.Body).Decode(&job); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Write([]byte(job.Name))
}
