resource "google_container_cluster" "gcp-cluster-client-certificate" {
  master_auth {
    client_certificate_config {
      issue_client_certificate = false
    }
  }
}
