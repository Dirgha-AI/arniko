resource "aws_lambda_permission" "account" {
  statement_id  = "allow-account"
  action        = "lambda:InvokeFunction"
  function_name = "worker"
  principal     = "arn:aws:iam::111122223333:root"
}
