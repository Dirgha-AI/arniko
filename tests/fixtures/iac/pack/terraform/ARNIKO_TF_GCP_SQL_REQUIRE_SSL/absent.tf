resource "google_sql_database_instance" "gcp-sql-require-ssl" {
  settings {
    ip_configuration {
      ipv4_enabled = false
    }
  }
}
