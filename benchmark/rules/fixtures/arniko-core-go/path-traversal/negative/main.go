package main

import (
	"net/http"
)

// Reports serves a fixed directory tree. net/http resolves the request path
// against the directory and refuses anything that escapes it.
func Reports(w http.ResponseWriter, r *http.Request) {
	http.FileServer(http.Dir("/srv/reports")).ServeHTTP(w, r)
}
