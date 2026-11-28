resource "google_compute_subnetwork" "gcp-subnet-flow-logs" {
  log_config {
    aggregation_interval = "INTERVAL_10_MIN"
  }
}
