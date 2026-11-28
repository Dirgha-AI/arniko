package config

fun connectionString(): String {
    val secret = System.getenv("SESSION_SECRET") ?: error("SESSION_SECRET is not set")
    return "postgres://app:$secret@db/app"
}
