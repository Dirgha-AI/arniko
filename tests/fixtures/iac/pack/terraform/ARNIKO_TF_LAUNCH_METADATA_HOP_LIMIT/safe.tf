resource "aws_launch_template" "web" {
  name          = "web"
  image_id      = "ami-0abcd1234"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}
