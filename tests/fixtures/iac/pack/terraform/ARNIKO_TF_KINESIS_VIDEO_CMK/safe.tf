resource "aws_kinesis_video_stream" "fixture" {
  name       = "doorbell"
  kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}
