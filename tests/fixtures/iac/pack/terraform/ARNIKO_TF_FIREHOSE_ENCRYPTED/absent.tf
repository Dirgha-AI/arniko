resource "aws_kinesis_firehose_delivery_stream" "fixture" {
  name        = "orders"
  destination = "extended_s3"
}
