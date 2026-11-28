resource "google_compute_firewall" "gcp-firewall-http-open" {
  allow {
    protocol = "tcp"
    ports    = ["80"]
  }
}
