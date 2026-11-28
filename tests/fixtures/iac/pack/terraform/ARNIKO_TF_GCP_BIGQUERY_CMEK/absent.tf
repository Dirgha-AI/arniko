resource "google_bigquery_dataset" "gcp-bigquery-cmek" {
  dataset_id = "google-managed-key"
}
