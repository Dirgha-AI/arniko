resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "Operator access through the VPN"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from the VPN range only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr]
  }

  egress {
    description = "Outbound through the NAT gateway"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.egress_cidr]
  }
}
