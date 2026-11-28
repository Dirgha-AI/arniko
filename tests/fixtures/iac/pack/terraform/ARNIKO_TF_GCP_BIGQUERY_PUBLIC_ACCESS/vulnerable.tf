resource "google_bigquery_dataset" "gcp-bigquery-public-access" {
  access {
    special_group = "allUsers"
  }
}
