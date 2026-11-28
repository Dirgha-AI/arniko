resource "aws_ebs_volume" "fixture" {
  availability_zone = "eu-west-1a"
  size              = 100
  encrypted         = false
}
