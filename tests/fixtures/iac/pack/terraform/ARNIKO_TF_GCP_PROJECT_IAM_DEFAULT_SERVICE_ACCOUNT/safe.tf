resource "google_project_iam_binding" "gcp-project-iam-default-service-account" {
  role    = "roles/run.developer"
  members = ["serviceAccount:runner@example.iam.gserviceaccount.com"]
}
