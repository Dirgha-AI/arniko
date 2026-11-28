package report

import (
	"database/sql"
	"fmt"
	"net/http"
)

// Rows returns the rows for the report the client asked for by name.
func Rows(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	report := r.URL.Query().Get("report")
	query := fmt.Sprintf("SELECT id, total FROM reports WHERE name = '%s'", report)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	w.WriteHeader(http.StatusOK)
}
