package config

object Config {
  // The names of the settings this build reads. None of them is a secret.
  val databasePasswordEnv = "DATABASE_PASSWORD"
  val apiKeyHeader = "X-Api-Key"
  val accessKeyEnv = "AWS_ACCESS_KEY_ID"

  def password: String = sys.env(databasePasswordEnv)
}
