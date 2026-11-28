package config

import (
	"database/sql"
	"os"
)

func Open() (*sql.DB, error) {
	secret := os.Getenv("SESSION_SECRET")
	return sql.Open("postgres", "postgres://app:"+secret+"@db/app")
}
