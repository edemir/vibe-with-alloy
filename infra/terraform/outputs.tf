output "shared_vpc_id" {
  value = google_compute_network.vibe_vpc.id
}

output "cloudrun_egress_subnet" {
  value = google_compute_subnetwork.cloudrun_egress.name
}

output "alloydb_psc_subnet" {
  value = google_compute_subnetwork.alloydb_psc.name
}

output "state_bucket_uri" {
  value = "gs://${google_storage_bucket.vibe_state.name}/"
}

output "deployer_service_account" {
  value = google_service_account.vibe_deployer.email
}

output "provisioner_service_account" {
  value = google_service_account.vibe_provisioner.email
}

output "custom_builder_role_name" {
  value = google_project_iam_custom_role.vibe_builder_scoped.name
}
