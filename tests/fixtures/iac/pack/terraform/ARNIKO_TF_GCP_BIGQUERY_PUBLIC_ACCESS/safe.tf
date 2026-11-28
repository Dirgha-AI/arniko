resource "google_bigquery_dataset" "gcp-bigquery-public-access" {
  access {
    role          = "READER"
    user_by_email = "ops@example.com"
  }
}
