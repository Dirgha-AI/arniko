package orders

import (
	"database/sql"
	"net/http"
)

type Orders struct {
	db *sql.DB
}

func (o *Orders) Run(w http.ResponseWriter, r *http.Request) {
	seat := r.URL.Query().Get("seat")
	fetch(o.db, seat)
}

func fetch(db *sql.DB, seat string) string {
	rows, err := db.Query("SELECT * FROM orders WHERE seat = '" + seat + "'")
	if err != nil {
		return ""
	}
	defer rows.Close()
	return "rows"
}
