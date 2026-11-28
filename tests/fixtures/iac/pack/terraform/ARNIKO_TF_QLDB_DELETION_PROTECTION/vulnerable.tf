resource "aws_qldb_ledger" "fixture" {
  name                = "audit"
  permissions_mode    = "STANDARD"
  deletion_protection = false
}
