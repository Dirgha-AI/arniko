resource "aws_lambda_function" "worker" {
  function_name                  = "worker"
  role                           = "arn:aws:iam::111122223333:role/worker"
  handler                        = "index.handler"
  runtime                        = "nodejs22.x"
  filename                       = "worker.zip"
  reserved_concurrent_executions = 10
}
