resource "aws_sqs_queue_policy" "fixture" {
  queue_url = "https://sqs.eu-west-1.amazonaws.com/123456789012/orders"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "arn:aws:iam::123456789012:root"
      Action    = "sqs:SendMessage"
      Resource  = "*"
    }]
  })
}
