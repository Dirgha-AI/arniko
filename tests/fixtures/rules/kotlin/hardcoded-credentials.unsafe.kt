package config

object Config {
    const val sessionSecret = "s3cr3t-session-key-value"
}

fun connectionString(): String = "postgres://app:${Config.sessionSecret}@db/app"
