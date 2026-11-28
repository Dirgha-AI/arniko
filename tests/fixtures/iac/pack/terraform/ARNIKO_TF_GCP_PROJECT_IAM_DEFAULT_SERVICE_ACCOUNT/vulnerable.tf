resource "google_project_iam_binding" "gcp-project-iam-default-service-account" {
  role    = "roles/run.developer"
  members = ["serviceAccount:12345-compute@developer.gserviceaccount.com"]
}
