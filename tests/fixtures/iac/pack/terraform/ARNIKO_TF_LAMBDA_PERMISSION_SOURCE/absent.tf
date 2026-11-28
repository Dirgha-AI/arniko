resource "aws_lambda_permission" "events" {
  action        = "lambda:InvokeFunction"
  function_name = "worker"
  principal     = "events.amazonaws.com"
}
