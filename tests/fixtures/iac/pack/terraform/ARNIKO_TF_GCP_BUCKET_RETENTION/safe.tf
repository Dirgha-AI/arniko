resource "google_storage_bucket" "gcp-bucket-retention" {
  retention_policy {
    retention_period = 2592000
  }
}
