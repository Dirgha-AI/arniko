package config

object Config {
  private val sessionSecret: String = sys.env.getOrElse("SESSION_SECRET", sys.error("SESSION_SECRET is not set"))
}

object Store {
  def connect: String = s"postgres://app:${Config.sessionSecret}@db/app"
}
