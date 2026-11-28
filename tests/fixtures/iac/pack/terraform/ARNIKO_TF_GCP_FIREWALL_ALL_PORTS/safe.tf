resource "google_compute_firewall" "gcp-firewall-all-ports" {
  source_ranges = ["10.0.0.0/8"]

  allow {
    protocol = "all"
  }
}
