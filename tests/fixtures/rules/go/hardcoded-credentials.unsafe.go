package config

import "database/sql"

const sessionSecret = "s3cr3t-session-key-value"

func Open() (*sql.DB, error) {
	return sql.Open("postgres", "postgres://app:"+sessionSecret+"@db/app")
}
