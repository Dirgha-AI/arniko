resource "google_storage_bucket_iam_member" "gcp-bucket-iam-all-users" {
  bucket = "assets"
  role   = "roles/storage.objectViewer"
  member = "user:ops@example.com"
}
