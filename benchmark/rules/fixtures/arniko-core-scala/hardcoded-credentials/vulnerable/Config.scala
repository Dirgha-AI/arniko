package config

object Config {
  val apiToken = "sk_live_9f2c8d7e6b5a4f3e"
  val databasePassword = "hunter2-prod-9f2c"

  def connectString: String = s"postgres://app:$databasePassword@db.internal/app"
}
