resource "aws_ecs_task_definition" "app" {
  family = "app"

  container_definitions = <<DEFINITIONS
[
  {
    "name": "app",
    "image": "app:1"
  }
]
DEFINITIONS
}
