resource "aws_launch_configuration" "web" {
  name                        = "web"
  image_id                    = "ami-0abcd1234"
  instance_type               = "t3.micro"
  associate_public_ip_address = false
}
