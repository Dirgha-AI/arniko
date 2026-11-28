resource "aws_elasticsearch_domain" "fixture" {
  domain_name = "search"

  encrypt_at_rest {
    enabled = false
  }
}
