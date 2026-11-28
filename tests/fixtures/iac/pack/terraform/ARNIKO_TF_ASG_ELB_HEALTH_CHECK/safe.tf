resource "aws_autoscaling_group" "web" {
  max_size           = 3
  min_size           = 1
  availability_zones = ["eu-west-1a"]
  target_group_arns  = ["arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/web/abc"]
  health_check_type  = "ELB"
}
