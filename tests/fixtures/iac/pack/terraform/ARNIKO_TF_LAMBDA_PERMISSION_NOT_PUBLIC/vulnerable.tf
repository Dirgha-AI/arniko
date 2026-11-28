resource "aws_lambda_permission" "public" {
  statement_id  = "allow-anyone"
  action        = "lambda:InvokeFunction"
  function_name = "worker"
  principal     = "*"
}
