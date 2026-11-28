resource "aws_eks_cluster" "main" {
  name     = "main"
  version  = "1.31"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    subnet_ids = ["subnet-0123456789"]
  }
}
