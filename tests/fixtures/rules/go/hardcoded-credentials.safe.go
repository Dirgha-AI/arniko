package config

import (
	"database/sql"
	"os"
)

func Open() (*sql.DB, error) {
	secret := os.Getenv("SESSION_SECRET")
	return sql.Open("postgres", "postgres://app:"+secret+"@db/app")
}

// Benign literals that share a credential-shaped name but are not secrets.
const apiToken = "no-key-required"
const tokenHeader = "X-Api-Token"
