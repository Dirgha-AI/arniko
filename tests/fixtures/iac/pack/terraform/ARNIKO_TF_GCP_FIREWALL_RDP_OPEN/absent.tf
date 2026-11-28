resource "google_compute_firewall" "gcp-firewall-rdp-open" {
  allow {
    protocol = "tcp"
    ports    = ["3389"]
  }
}
