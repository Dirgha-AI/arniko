package query

import (
	"database/sql"
	"fmt"
	"net/http"
)

// statementFor builds the statement for a filter name the caller supplies.
func statementFor(name string) string {
	return fmt.Sprintf("SELECT id FROM items WHERE name = '%s'", name)
}

// Items runs the query for the name in the query string.
func Items(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(statementFor(r.FormValue("name")))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	w.WriteHeader(http.StatusOK)
}
