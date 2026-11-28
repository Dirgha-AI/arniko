resource "google_compute_instance" "gcp-instance-block-project-ssh-keys" {
  metadata = {
    block-project-ssh-keys = "false"
  }
}
