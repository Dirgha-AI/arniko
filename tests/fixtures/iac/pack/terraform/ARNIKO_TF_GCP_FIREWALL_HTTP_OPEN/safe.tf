resource "google_compute_firewall" "gcp-firewall-http-open" {
  source_ranges = ["10.0.0.0/8"]

  allow {
    protocol = "tcp"
    ports    = ["80"]
  }
}
