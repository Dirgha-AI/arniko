resource "aws_elb" "web" {
  name               = "web"
  availability_zones = ["eu-west-1a"]

  access_logs {
    bucket   = "web-elb-logs"
    interval = 60
    enabled  = false
  }

  listener {
    instance_port     = 80
    instance_protocol = "HTTP"
    lb_port           = 443
    lb_protocol       = "HTTPS"
  }
}
