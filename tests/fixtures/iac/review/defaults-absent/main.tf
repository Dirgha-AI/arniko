# Neither resource sets the attribute that decides the finding. AWS leaves a
# Kinesis stream unencrypted and GCP gives a firewall every source by default, so
# the absence is the vulnerability rather than the absence of one.
resource "aws_kinesis_stream" "unencrypted" {
  name       = "unencrypted"
  shard_count = 1
}

resource "google_compute_firewall" "open" {
  name    = "open"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
