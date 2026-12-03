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

output "publisher_service_account" {
  value = google_service_account.vibe_publisher.email
}

output "builder_service_account" {
  value = google_service_account.vibe_builder.email
}

output "publisher_url" {
  description = "Base URL builders call (with `gcloud auth print-identity-token`). Empty until `publisher_image` is set."
  value       = try(google_cloud_run_v2_service.publisher[0].uri, "")
}

output "housing_config_json" {
  description = "Machine-readable housing configuration bundled into `<org>-vibe-workgroup/references/vibe-housing.json`."
  value = jsonencode({
    project_id            = var.project_id
    region                = var.region
    state_bucket          = google_storage_bucket.vibe_state.name
    vpc_network           = google_compute_network.vibe_vpc.name
    vpc_subnet            = google_compute_subnetwork.cloudrun_egress.name
    publisher_url         = try(google_cloud_run_v2_service.publisher[0].uri, "")
    allowed_email_domains = var.allowed_email_domains
    team_share_principal  = var.team_share_principal
    local_dev = {
      default_store = "pglite"
      uploads_dir   = "./data/uploads"
    }
  })
}
