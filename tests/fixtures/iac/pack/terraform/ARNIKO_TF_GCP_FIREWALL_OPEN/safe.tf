resource "google_compute_firewall" "fixture" {
  name         = "ssh"
  network      = "default"
  source_ranges = ["10.0.0.0/8"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
