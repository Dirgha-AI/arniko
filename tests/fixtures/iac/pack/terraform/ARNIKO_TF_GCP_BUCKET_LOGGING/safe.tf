resource "google_storage_bucket" "gcp-bucket-logging" {
  logging {
    log_bucket = "audit-logs"
  }
}
