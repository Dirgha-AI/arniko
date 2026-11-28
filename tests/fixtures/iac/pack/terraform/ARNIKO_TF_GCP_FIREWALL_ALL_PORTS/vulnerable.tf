resource "google_compute_firewall" "gcp-firewall-all-ports" {
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "all"
  }
}
