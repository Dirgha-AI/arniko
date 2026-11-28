resource "aws_instance" "web" {
  ami                  = "ami-0abcd1234"
  instance_type        = "t3.micro"
  iam_instance_profile = "app-instance-profile"
}
