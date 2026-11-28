resource "aws_ecs_service" "app" {
  name            = "app"
  cluster         = "app"
  task_definition = "app:1"
  desired_count   = 2
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = ["subnet-0123456789"]
    assign_public_ip = false
  }
}
