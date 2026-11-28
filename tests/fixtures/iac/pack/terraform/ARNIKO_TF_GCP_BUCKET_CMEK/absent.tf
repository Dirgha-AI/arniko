resource "google_storage_bucket" "gcp-bucket-cmek" {
  name = "google-managed-key"
  location = "US"
}
