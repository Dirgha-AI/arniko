resource "google_storage_bucket" "fixture" {
  name           = "arniko-assets"
  location       = "EU"
  predefined_acl = "publicRead"
}
