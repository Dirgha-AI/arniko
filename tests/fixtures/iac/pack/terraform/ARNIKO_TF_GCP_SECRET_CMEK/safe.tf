resource "google_secret_manager_secret" "gcp-secret-cmek" {
  secret_id = "token"

  replication {
    auto {
      customer_managed_encryption {
        kms_key_name = "projects/p/locations/europe/keyRings/r/cryptoKeys/secret"
      }
    }
  }
}
