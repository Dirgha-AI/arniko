resource "aws_iam_policy" "wildcard_jsonencode" {
  name = "wildcard-jsonencode"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
