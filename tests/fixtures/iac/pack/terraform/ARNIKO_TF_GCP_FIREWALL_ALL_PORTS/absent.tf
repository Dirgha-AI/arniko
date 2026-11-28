resource "google_compute_firewall" "gcp-firewall-all-ports" {
  allow {
    protocol = "all"
  }
}
