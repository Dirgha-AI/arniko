resource "google_sql_database_instance" "gcp-sql-public-ip" {
  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = false
    }
  }
}
