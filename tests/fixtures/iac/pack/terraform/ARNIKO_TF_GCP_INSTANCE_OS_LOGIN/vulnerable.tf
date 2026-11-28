resource "google_compute_instance" "gcp-instance-os-login" {
  metadata = {
    enable-oslogin = "false"
  }
}
