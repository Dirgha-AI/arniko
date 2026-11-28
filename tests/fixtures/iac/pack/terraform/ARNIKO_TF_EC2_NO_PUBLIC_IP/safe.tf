resource "aws_instance" "web" {
  ami                         = "ami-0abcd1234"
  instance_type               = "t3.micro"
  subnet_id                   = "subnet-0123456789"
  associate_public_ip_address = false
}
