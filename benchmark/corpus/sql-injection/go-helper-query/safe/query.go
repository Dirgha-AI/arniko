package query

import (
	"database/sql"
	"net/http"
)

const statement = "SELECT id FROM items WHERE name = $1"

// Items runs the fixed statement with the name bound to it.
func Items(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(statement, r.FormValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	w.WriteHeader(http.StatusOK)
}
