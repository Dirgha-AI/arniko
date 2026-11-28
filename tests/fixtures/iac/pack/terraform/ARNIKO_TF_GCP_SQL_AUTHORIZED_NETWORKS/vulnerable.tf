resource "google_sql_database_instance" "gcp-sql-authorized-networks" {
  settings {
    ip_configuration {
      authorized_networks {
        name  = "everything"
        value = "0.0.0.0/0"
      }
    }
  }
}
