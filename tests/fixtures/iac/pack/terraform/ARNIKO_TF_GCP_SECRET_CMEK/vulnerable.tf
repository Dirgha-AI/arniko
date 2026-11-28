resource "google_secret_manager_secret" "gcp-secret-cmek" {
  secret_id = "token"

  replication {
    auto {}
  }
}
