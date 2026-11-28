package store

import (
	"database/sql"
	"net/http"
)

func Tenant(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	row := db.QueryRow("SELECT name FROM tenants WHERE id = $1", id)
	var name string
	row.Scan(&name)
	w.Write([]byte(name))
}
