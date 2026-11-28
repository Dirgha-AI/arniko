resource "google_sql_database_instance" "gcp-sql-authorized-networks" {
  settings {
    ip_configuration {
      ipv4_enabled = false
    }
  }
}
