resource "aws_sqs_queue" "fixture" {
  name              = "orders"
  kms_master_key_id = "alias/arniko-queues"
}
