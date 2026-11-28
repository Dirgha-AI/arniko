resource "aws_elasticsearch_domain" "fixture" {
  domain_name = "search"

  vpc_options {
    subnet_ids = ["subnet-0123456789abcdef0"]
  }
}
