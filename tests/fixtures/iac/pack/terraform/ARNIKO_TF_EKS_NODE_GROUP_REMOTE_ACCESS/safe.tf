resource "aws_eks_node_group" "workers" {
  cluster_name    = "main"
  node_group_name = "workers"
  node_role_arn   = "arn:aws:iam::111122223333:role/eks-node"
  subnet_ids      = ["subnet-0123456789"]

  remote_access {
    ec2_ssh_key               = "deploy"
    source_security_group_ids = ["sg-0123456789"]
  }
}
