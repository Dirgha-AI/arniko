package ingest

import (
	"encoding/gob"
	"net/http"
)

type Event struct {
	Kind string
	Body string
}

func Ingest(w http.ResponseWriter, r *http.Request) {
	var event Event
	gob.NewDecoder(r.Body).Decode(&event)
	w.Write([]byte(event.Kind))
}
