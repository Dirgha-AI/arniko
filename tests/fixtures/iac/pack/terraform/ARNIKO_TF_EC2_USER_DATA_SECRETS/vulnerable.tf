resource "aws_instance" "web" {
  ami           = "ami-0abcd1234"
  instance_type = "t3.micro"

  user_data = <<-EOF
    #!/bin/bash
    export DB_PASSWORD=hunter2
  EOF
}
