resource "aws_lambda_permission" "events" {
  statement_id  = "allow-events"
  action        = "lambda:InvokeFunction"
  function_name = "worker"
  principal     = "events.amazonaws.com"
}
