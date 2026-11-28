resource "google_storage_bucket" "gcp-bucket-cmek" {
  default_kms_key_name = "projects/p/locations/europe/keyRings/r/cryptoKeys/bucket"
}
