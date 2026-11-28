resource "aws_sns_topic_policy" "fixture" {
  arn = "arn:aws:sns:eu-west-1:123456789012:alerts"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "arn:aws:iam::123456789012:root"
      Action    = "sns:Publish"
      Resource  = "*"
    }]
  })
}
