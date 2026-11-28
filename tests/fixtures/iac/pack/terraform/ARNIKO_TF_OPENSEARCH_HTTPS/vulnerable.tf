resource "aws_elasticsearch_domain" "fixture" {
  domain_name = "search"

  domain_endpoint_options {
    enforce_https = false
  }
}
