resource "google_kms_crypto_key" "gcp-kms-rotation" {
  rotation_period = "7776000s"
}
