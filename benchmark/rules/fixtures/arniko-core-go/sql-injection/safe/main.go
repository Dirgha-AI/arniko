package main

import (
	"database/sql"
	"net/http"
)

// FindEmail returns the address stored for the name in the query string.
func FindEmail(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	var email string
	if err := db.QueryRow("SELECT email FROM users WHERE name = $1", name).Scan(&email); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write([]byte(email))
}
