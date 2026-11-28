resource "google_compute_firewall" "gcp-firewall-ssh-open" {
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
