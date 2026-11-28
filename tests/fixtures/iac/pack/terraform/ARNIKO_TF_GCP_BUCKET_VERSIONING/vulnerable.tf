resource "google_storage_bucket" "gcp-bucket-versioning" {
  versioning {
    enabled = false
  }
}
