resource "aws_lambda_function" "worker" {
  function_name          = "worker"
  role                   = "arn:aws:iam::111122223333:role/worker"
  handler                = "index.handler"
  runtime                = "nodejs22.x"
  filename               = "worker.zip"
  code_signing_config_arn = "arn:aws:lambda:eu-west-1:111122223333:code-signing-config:csc-abc"
}
