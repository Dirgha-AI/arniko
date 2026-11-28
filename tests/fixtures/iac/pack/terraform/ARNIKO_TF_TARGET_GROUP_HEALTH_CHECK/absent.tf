resource "aws_lb_target_group" "web" {
  name        = "web"
  port        = 443
  protocol    = "HTTPS"
  vpc_id      = "vpc-0123456789"
  target_type = "instance"
}
