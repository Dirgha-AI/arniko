resource "google_project_iam_binding" "gcp-project-iam-primitive-roles" {
  role    = "roles/logging.viewer"
  members = ["user:ops@example.com"]
}
