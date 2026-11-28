resource "aws_eks_cluster" "fixture" {
  name = "cluster"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0"]
    endpoint_public_access = false
  }
}
