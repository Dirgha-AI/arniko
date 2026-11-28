resource "google_project_iam_binding" "gcp-project-iam-primitive-roles" {
  members = ["user:ops@example.com"]
}
