package main

import (
	"database/sql"
)

const databasePassword = "hunter2-prod-9f2c"

// Connect opens the production database.
func Connect(dsn string) (*sql.DB, error) {
	return sql.Open("postgres", "postgres://app:"+databasePassword+"@db.internal/app")
}
