resource "aws_elasticsearch_domain" "fixture" {
  domain_name = "search"

  advanced_security_options {
    enabled                        = false
    internal_user_database_enabled = true
  }
}
