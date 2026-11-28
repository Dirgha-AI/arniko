package handlers

import (
	"database/sql"
)

type Store struct {
	db *sql.DB
}

// FindOrders concatenates the caller's value into SQL.
func FindOrders(name string) string {
	return query(name)
}

func query(name string) string {
	var store Store
	return store.lookup(name)
}

func (s *Store) lookup(name string) string {
	rows, err := s.db.Query("SELECT id FROM orders WHERE name = '" + name + "'")
	if err != nil {
		return ""
	}
	defer rows.Close()
	return "rows"
}
