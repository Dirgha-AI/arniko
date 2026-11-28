resource "aws_sns_topic" "fixture" {
  name              = "alerts"
  kms_master_key_id = "alias/arniko-topics"
}
