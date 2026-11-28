resource "aws_elasticsearch_domain" "fixture" {
  domain_name = "search"

  advanced_security_options {
    enabled                        = true
    internal_user_database_enabled = true
  }
}
