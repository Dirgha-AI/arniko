resource "google_compute_firewall" "gcp-firewall-ssh-open" {
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
