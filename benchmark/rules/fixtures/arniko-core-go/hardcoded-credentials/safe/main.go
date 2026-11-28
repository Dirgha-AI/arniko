package main

import (
	"database/sql"
	"errors"
	"os"
)

// Connect opens the database with the password from the environment.
func Connect(dsn string) (*sql.DB, error) {
	password := os.Getenv("DATABASE_PASSWORD")
	if password == "" {
		return nil, errors.New("DATABASE_PASSWORD is not set")
	}
	return sql.Open("postgres", "postgres://app:"+password+"@db.internal/app")
}
