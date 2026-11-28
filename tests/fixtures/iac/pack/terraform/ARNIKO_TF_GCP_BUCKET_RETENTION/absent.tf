resource "google_storage_bucket" "gcp-bucket-retention" {
  name = "no-retention"
  location = "US"
}
