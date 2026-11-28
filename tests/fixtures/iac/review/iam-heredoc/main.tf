resource "aws_iam_policy" "wildcard_heredoc" {
  name   = "wildcard-heredoc"
  policy = <<EOT
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOT
}
