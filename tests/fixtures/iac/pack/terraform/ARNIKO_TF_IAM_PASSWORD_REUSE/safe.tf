resource "aws_iam_account_password_policy" "main" {
  password_reuse_prevention = 24
}
