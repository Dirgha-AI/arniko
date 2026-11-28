resource "google_compute_instance" "gcp-instance-public-ip" {
  network_interface {
    network    = "default"
    network_ip = "10.0.0.5"
  }
}
