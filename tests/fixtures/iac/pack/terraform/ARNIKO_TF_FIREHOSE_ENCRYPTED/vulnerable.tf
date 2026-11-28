resource "aws_kinesis_firehose_delivery_stream" "fixture" {
  name        = "orders"
  destination = "extended_s3"

  server_side_encryption {
    enabled  = false
    key_type = "AWS_OWNED_CMK"
  }
}
