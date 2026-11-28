resource "aws_mq_broker" "fixture" {
  broker_name = "queue"

  log {
    general = false
  }
}
