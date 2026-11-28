resource "google_compute_instance" "gcp-instance-public-ip" {
  network_interface {
    network = "default"

    access_config {}
  }
}
