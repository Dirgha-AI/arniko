resource "google_compute_firewall" "fixture" {
  name    = "ssh"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
