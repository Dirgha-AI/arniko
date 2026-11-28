resource "aws_elasticsearch_domain" "fixture" {
  domain_name = "search"

  node_to_node_encryption {
    enabled = false
  }
}
