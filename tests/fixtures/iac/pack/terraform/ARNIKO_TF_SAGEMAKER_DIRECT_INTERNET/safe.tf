resource "aws_sagemaker_notebook_instance" "ml" {
  name                    = "ml"
  instance_type           = "ml.t2.medium"
  role_arn                = "arn:aws:iam::111122223333:role/ml"
  direct_internet_access  = "Disabled"
}
