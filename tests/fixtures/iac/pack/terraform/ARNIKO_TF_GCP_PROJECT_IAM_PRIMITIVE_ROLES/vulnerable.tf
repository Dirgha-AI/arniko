resource "google_project_iam_binding" "gcp-project-iam-primitive-roles" {
  role    = "roles/editor"
  members = ["user:ops@example.com"]
}
