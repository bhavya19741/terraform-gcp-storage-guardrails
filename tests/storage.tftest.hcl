mock_provider "google" {}

variables {
  project_id  = "example-lab"
  bucket_name = "example-lab-evidence"
  location    = "ASIA-SOUTH1"
}

run "private_evidence" {
  command = plan

  assert {
    condition     = google_storage_bucket.evidence.public_access_prevention == "enforced" && google_storage_bucket.evidence.uniform_bucket_level_access
    error_message = "Public access or object ACLs could bypass the bucket policy."
  }

  assert {
    condition     = google_storage_bucket.evidence.versioning[0].enabled && !google_storage_bucket.evidence.force_destroy
    error_message = "Keep previous versions and reject destruction of a populated bucket."
  }

  assert {
    condition     = one(one(google_storage_bucket.evidence.lifecycle_rule).condition).days_since_noncurrent_time == 30
    error_message = "Only expire versions after 30 days as noncurrent."
  }
}

run "reject_invalid_name" {
  command = plan
  variables {
    bucket_name = "Bad Name"
  }
  expect_failures = [var.bucket_name]
}

run "reject_project_number" {
  command = plan
  variables {
    project_id = "123456789012"
  }
  expect_failures = [var.project_id]
}

run "reject_trailing_hyphen" {
  command = plan
  variables {
    project_id = "example-"
  }
  expect_failures = [var.project_id]
}
