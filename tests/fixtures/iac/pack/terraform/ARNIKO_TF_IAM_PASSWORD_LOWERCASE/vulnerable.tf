resource "aws_iam_account_password_policy" "main" {
  require_lowercase_characters = false
}
