package config

// The names of the settings this build reads. None of them is a secret.
const val DATABASE_PASSWORD_ENV = "DATABASE_PASSWORD"
const val API_KEY_HEADER = "X-Api-Key"
const val ACCESS_KEY_ENV = "AWS_ACCESS_KEY_ID"

fun password(): String = System.getenv(DATABASE_PASSWORD_ENV)
