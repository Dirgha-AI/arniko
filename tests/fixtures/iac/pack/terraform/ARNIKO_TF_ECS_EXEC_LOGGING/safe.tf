resource "aws_ecs_cluster" "app" {
  name = "app"

  configuration {
    execute_command_configuration {
      logging    = "OVERRIDE"
      kms_key_id = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

      log_configuration {
        cloud_watch_log_group_name = "/aws/ecs/exec"
      }
    }
  }
}
