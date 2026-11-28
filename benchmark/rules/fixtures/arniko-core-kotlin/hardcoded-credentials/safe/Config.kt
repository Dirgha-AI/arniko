package config

fun connectString(): String {
    val password = System.getenv("DATABASE_PASSWORD")
        ?: error("DATABASE_PASSWORD is not set")
    return "postgres://app:$password@db.internal/app"
}
