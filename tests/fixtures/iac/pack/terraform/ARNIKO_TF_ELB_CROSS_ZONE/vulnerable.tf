resource "aws_elb" "web" {
  name                      = "web"
  availability_zones        = ["eu-west-1a", "eu-west-1b"]
  cross_zone_load_balancing = false

  listener {
    instance_port     = 80
    instance_protocol = "HTTP"
    lb_port           = 443
    lb_protocol       = "HTTPS"
  }
}
