package orders

import (
	"database/sql"
	"net/http"
)

type Orders struct {
	db *sql.DB
}

// A closed set of statements: nothing from the request reaches the query string.
func (o *Orders) Run(w http.ResponseWriter, r *http.Request) {
	fetch(o.db, r.URL.Query().Get("seat"))
}

func fetch(db *sql.DB, seat string) string {
	statement := "SELECT * FROM orders WHERE active = true"
	rows, err := db.Query(statement)
	if err != nil {
		return ""
	}
	defer rows.Close()
	return seat
}
