resource "google_sql_database_instance" "gcp-sql-point-in-time-recovery" {
  settings {
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = false
    }
  }
}
