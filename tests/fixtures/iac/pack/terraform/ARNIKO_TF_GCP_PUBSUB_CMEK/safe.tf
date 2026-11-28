resource "google_pubsub_topic" "gcp-pubsub-cmek" {
  kms_key_name = "projects/p/locations/europe/keyRings/r/cryptoKeys/pubsub"
}
