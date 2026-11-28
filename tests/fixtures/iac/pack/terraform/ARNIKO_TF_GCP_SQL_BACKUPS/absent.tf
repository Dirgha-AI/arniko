resource "google_sql_database_instance" "gcp-sql-backups" {
  settings {
    ip_configuration {
      ipv4_enabled = false
    }
  }
}
