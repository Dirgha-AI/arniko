package main

import (
	"database/sql"
	"net/http"
)

// statements are the three queries the report page offers. None of them takes
// a value from the request; the request picks which one to run.
var statements = map[string]string{
	"active":   "SELECT count(*) FROM users WHERE active",
	"disabled": "SELECT count(*) FROM users WHERE NOT active",
	"all":      "SELECT count(*) FROM users",
}

// Count runs the count the request named.
func Count(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	var total int
	if err := db.QueryRow(statements[kind]).Scan(&total); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write([]byte(http.StatusText(http.StatusOK)))
}
