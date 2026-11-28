resource "aws_ecs_task_definition" "app" {
  family                   = "app"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"

  container_definitions = <<DEFINITIONS
[
  {
    "name": "app",
    "image": "app:1",
    "readonlyRootFilesystem": false
  }
]
DEFINITIONS
}
