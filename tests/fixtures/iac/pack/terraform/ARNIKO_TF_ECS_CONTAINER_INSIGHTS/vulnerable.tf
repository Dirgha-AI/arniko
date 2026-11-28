resource "aws_ecs_cluster" "app" {
  name = "app"

  setting {
    name  = "containerInsights"
    value = "disabled"
  }
}
