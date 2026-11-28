resource "aws_autoscaling_group" "web" {
  max_size         = 3
  min_size         = 1
  availability_zones = ["eu-west-1a"]
  launch_configuration = "web"
}
