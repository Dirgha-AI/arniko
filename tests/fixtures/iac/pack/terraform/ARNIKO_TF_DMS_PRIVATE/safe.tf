resource "aws_dms_replication_instance" "fixture" {
  replication_instance_id = "replication"
  publicly_accessible     = false
}
