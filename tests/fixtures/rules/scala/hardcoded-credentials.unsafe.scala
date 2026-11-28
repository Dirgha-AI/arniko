package config

object Config {
  val sessionSecret = "s3cr3t-session-key-value"
}

object Store {
  def connect: String = s"postgres://app:${Config.sessionSecret}@db/app"
}
