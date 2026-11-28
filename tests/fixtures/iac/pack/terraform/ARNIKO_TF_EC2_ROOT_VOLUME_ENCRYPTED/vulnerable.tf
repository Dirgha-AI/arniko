resource "aws_instance" "web" {
  ami           = "ami-0abcd1234"
  instance_type = "t3.micro"

  root_block_device {
    volume_size = 8
    encrypted   = false
  }
}
