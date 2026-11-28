resource "google_compute_instance" "gcp-instance-serial-port" {
  metadata = {
    serial-port-enable = "false"
  }
}
