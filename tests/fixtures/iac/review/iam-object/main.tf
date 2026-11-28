resource "aws_iam_policy" "wildcard_object" {
  name = "wildcard-object"
  policy = {
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  }
}
