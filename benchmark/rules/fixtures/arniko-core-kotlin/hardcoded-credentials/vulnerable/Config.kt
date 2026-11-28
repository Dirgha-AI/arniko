package config

const val API_TOKEN = "sk_live_9f2c8d7e6b5a4f3e"
const val databasePassword = "hunter2-prod-9f2c"

fun connectString(): String = "postgres://app:$databasePassword@db.internal/app"
