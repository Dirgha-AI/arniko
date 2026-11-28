package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

// FindEmail returns the address stored for the name in the query string.
func FindEmail(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	query := fmt.Sprintf("SELECT email FROM users WHERE name = '%s'", name)
	var email string
	if err := db.QueryRow(query).Scan(&email); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write([]byte(email))
}
