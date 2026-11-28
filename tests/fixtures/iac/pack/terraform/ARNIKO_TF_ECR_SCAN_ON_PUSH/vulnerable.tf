resource "aws_ecr_repository" "fixture" {
  name = "arniko"

  image_scanning_configuration {
    scan_on_push = false
  }
}
