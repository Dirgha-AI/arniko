resource "google_sql_database_instance" "gcp-sql-backups" {
  settings {
    backup_configuration {
      enabled = false
    }
  }
}
