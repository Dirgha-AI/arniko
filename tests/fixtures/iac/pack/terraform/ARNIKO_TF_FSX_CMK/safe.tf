resource "aws_fsx_ontap_file_system" "fixture" {
  storage_capacity = 1024
  subnet_ids       = ["subnet-0123456789abcdef0"]
  kms_key_id       = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}
