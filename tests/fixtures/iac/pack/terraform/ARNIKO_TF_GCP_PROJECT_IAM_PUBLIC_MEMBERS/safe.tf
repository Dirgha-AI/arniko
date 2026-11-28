resource "google_project_iam_member" "gcp-project-iam-public-members" {
  role   = "roles/viewer"
  member = "user:ops@example.com"
}
