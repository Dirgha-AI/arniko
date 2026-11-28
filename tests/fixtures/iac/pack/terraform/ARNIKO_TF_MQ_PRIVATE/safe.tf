resource "aws_mq_broker" "fixture" {
  broker_name         = "queue"
  publicly_accessible = false
}
