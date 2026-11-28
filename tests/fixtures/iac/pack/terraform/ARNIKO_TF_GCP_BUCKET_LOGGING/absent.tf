resource "google_storage_bucket" "gcp-bucket-logging" {
  name = "no-logging"
  location = "US"
}
