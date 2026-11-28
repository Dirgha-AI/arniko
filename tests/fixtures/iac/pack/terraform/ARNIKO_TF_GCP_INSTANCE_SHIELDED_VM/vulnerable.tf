resource "google_compute_instance" "gcp-instance-shielded-vm" {
  shielded_vm_config {
    enable_vtpm = false
  }
}
