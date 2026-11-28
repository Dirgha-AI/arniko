package store

import (
	"database/sql"
	"fmt"
	"net/http"
)

func Tenant(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	row := db.QueryRow(fmt.Sprintf("SELECT name FROM tenants WHERE id = %s", id))
	var name string
	row.Scan(&name)
	w.Write([]byte(name))
}
