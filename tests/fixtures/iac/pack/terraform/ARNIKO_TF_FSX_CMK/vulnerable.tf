resource "aws_fsx_ontap_file_system" "fixture" {
  storage_capacity = 1024
  subnet_ids       = ["subnet-0123456789abcdef0"]
}
