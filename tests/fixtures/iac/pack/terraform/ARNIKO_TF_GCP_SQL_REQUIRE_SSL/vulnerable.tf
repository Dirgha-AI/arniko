resource "google_sql_database_instance" "gcp-sql-require-ssl" {
  settings {
    ip_configuration {
      require_ssl = false
    }
  }
}
