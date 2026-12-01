output "housing_project_id" {
  description = "Provisioned GCP Housing Project ID."
  value       = var.project_id
}

output "state_bucket_name" {
  description = "Hierarchical Namespace GCS bucket hosting tenant Managed Folders."
  value       = google_storage_bucket.vibe_state.name
}

output "shared_vpc_name" {
  value = google_compute_network.vibe_vpc.name
}

output "cloudrun_egress_subnet" {
  value = google_compute_subnetwork.cloudrun_egress.name
}

output "alloydb_psc_subnet" {
  value = google_compute_subnetwork.alloydb_psc.name
}

output "deployer_service_account" {
  value = google_service_account.vibe_deployer.email
}

output "provisioner_service_account" {
  value = google_service_account.vibe_provisioner.email
}

output "provisioner_url" {
  description = "IAP-protected Cloud Run URL for `vibe-provisioner` (if `provisioner_image` was supplied)."
  value       = length(google_cloud_run_v2_service.vibe_provisioner_mcp) > 0 ? google_cloud_run_v2_service.vibe_provisioner_mcp[0].uri : ""
}

output "housing_config_json" {
  description = "Machine-readable housing configuration consumed automatically by `vibe-express-shared` scripts (`vibe-housing.json`)."
  value = jsonencode({
    project_id        = var.project_id
    region            = var.region
    state_bucket      = google_storage_bucket.vibe_state.name
    vpc_network       = google_compute_network.vibe_vpc.name
    vpc_subnet        = google_compute_subnetwork.cloudrun_egress.name
    org_tag_namespace = local.tag_namespace
    workforce_pool_id = var.workforce_pool_id
    provisioner_url   = length(google_cloud_run_v2_service.vibe_provisioner_mcp) > 0 ? google_cloud_run_v2_service.vibe_provisioner_mcp[0].uri : ""
  })
}
