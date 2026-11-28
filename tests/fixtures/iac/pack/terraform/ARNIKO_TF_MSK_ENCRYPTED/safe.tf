resource "aws_msk_cluster" "fixture" {
  cluster_name  = "events"
  kafka_version = "3.5.1"

  encryption_info {
    encryption_at_rest_kms_key_arn = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"

    encryption_in_transit {
      client_broker = "TLS"
    }
  }
}
