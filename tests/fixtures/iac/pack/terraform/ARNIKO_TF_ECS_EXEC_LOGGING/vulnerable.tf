resource "aws_ecs_cluster" "app" {
  name = "app"

  configuration {
    execute_command_configuration {
      logging = "NONE"
    }
  }
}
