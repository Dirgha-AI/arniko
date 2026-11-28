package main

import (
	"os"
	"strconv"
)

// The names of the settings this build reads, and a value that is a setting
// rather than a secret. Neither holds a credential.
const (
	databasePasswordEnv = "DATABASE_PASSWORD"
	apiKeyHeader        = "X-Api-Key"
	accessKeyEnv        = "AWS_ACCESS_KEY_ID"
)

// Retries is a configuration value, not a secret.
var secretRetries = strconv.Itoa(3)

func passwordFromEnv() string {
	return os.Getenv(databasePasswordEnv)
}
