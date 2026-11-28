resource "aws_lb_target_group" "web" {
  name   = "web"
  port   = 443
  vpc_id = "vpc-0123456789"
}
