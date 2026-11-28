resource "google_bigquery_dataset" "gcp-bigquery-cmek" {
  default_encryption_configuration {
    kms_key_name = "projects/p/locations/europe/keyRings/r/cryptoKeys/bq"
  }
}
