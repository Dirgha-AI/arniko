resource "aws_kinesis_stream" "fixture" {
  name            = "orders"
  shard_count     = 1
  encryption_type = "NONE"
}
