package config

object Config {
  private val databasePassword: String =
    sys.env.getOrElse("DATABASE_PASSWORD", sys.error("DATABASE_PASSWORD is not set"))

  def connectString: String = s"postgres://app:$databasePassword@db.internal/app"
}
