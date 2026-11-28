resource "google_compute_instance" "gcp-instance-ip-forwarding" {
  can_ip_forward = false
}
