resource "aws_lb" "web" {
  name               = "web"
  load_balancer_type = "application"
  subnets            = ["subnet-0123456789"]

  access_logs {
    bucket  = "web-lb-logs"
    enabled = false
  }
}
