resource "aws_launch_template" "web" {
  name          = "web"
  image_id      = "ami-0abcd1234"
  instance_type = "t3.micro"
}
