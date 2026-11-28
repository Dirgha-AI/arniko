resource "aws_ecs_task_definition" "app" {
  family   = "app"
  pid_mode = "task"

  container_definitions = <<DEFINITIONS
[
  {
    "name": "app",
    "image": "app:1"
  }
]
DEFINITIONS
}
