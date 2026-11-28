resource "aws_wafv2_web_acl" "edge" {
  name        = "edge"
  description = "no rules at all"
  scope       = "REGIONAL"

  default_action {
    block {}
  }

  visibility_config {
    cloudwatch_metrics_enabled = false
    metric_name                = "edge"
    sampled_requests_enabled   = false
  }
}
