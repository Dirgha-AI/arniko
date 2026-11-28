variable "policy_document" {
  type = string
}

resource "aws_iam_policy" "from_variable" {
  name   = "from-variable"
  policy = jsonencode(var.policy_document)
}

resource "aws_iam_policy" "from_local" {
  name = "from-local"
  policy = jsonencode(local.document)
}

locals {
  document = { Version = "2012-10-17" }
}
