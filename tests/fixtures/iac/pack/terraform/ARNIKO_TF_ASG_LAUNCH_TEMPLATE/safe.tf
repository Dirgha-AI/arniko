resource "aws_autoscaling_group" "web" {
  max_size           = 3
  min_size           = 1
  availability_zones = ["eu-west-1a"]

  launch_template {
    id      = "lt-0123456789"
    version = "$Latest"
  }
}
