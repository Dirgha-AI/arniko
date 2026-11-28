resource "aws_msk_cluster" "fixture" {
  cluster_name  = "events"
  kafka_version = "3.5.1"

  logging_info {
    broker_logs {
      cloudwatch_logs {
        enabled   = true
        log_group = "/aws/msk/events"
      }
    }
  }
}
