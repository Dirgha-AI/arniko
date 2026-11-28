resource "google_sql_database_instance" "gcp-sql-authorized-networks" {
  settings {
    ip_configuration {
      authorized_networks {
        name  = "office"
        value = "203.0.113.0/24"
      }
    }
  }
}
