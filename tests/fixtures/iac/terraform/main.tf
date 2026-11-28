resource "aws_s3_bucket" "public" {
  bucket = "arniko-exports"
  acl    = "public-read"
}

resource "aws_security_group" "bastion" {
  name   = "bastion"
  vpc_id = var.vpc_id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "reporting" {
  engine            = "postgres"
  publicly_accessible = true
  storage_encrypted = false
}

resource "aws_ebs_volume" "vault" {
  availability_zone = "eu-west-1a"
  encrypted         = true
}

resource "aws_s3_bucket" "disabled" {
  count  = 0
  bucket = "not-created"
}

resource "aws_kms_key" "logs" {
  description         = "logs"
  enable_key_rotation = var.rotation
}
