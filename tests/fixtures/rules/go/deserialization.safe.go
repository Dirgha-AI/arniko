package ingest

import (
	"encoding/json"
	"net/http"
)

type Event struct {
	Kind string `json:"kind"`
}

func Ingest(w http.ResponseWriter, r *http.Request) {
	var event Event
	if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
		http.Error(w, "bad event", http.StatusBadRequest)
		return
	}
	w.Write([]byte(event.Kind))
}
