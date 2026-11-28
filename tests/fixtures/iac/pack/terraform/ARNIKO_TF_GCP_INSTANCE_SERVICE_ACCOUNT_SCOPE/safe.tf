resource "google_compute_instance" "gcp-instance-service-account-scope" {
  service_account {
    email  = "app@example.iam.gserviceaccount.com"
    scopes = ["https://www.googleapis.com/auth/devstorage.read_only"]
  }
}
