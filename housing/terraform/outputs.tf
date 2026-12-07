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

output "region" {
  value = var.region
}

output "publisher_repo" {
  description = "Artifact Registry path that bootstrap.sh pushes the vibe-publisher image to."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.vibe_apps.repository_id}/vibe-publisher"
}

output "publisher_image" {
  description = "Digest currently deployed (bootstrap.sh reuses it so a re-run never removes the publisher)."
  value       = var.publisher_image
}

output "workgroup_skill_name" {
  value = "${var.org_slug}-vibe-workgroup"
}

output "workgroup_skill_md" {
  description = "SKILL.md for builders; bootstrap.sh packages it into the ./<org_slug>-vibe-workgroup plugin."
  value = templatefile("${path.module}/workgroup_skill.md.tftpl", {
    org_slug              = var.org_slug
    company_domain        = var.allowed_email_domains[0]
    publisher_url         = try(google_cloud_run_v2_service.publisher[0].uri, "")
    allowed_email_domains = join(", ", var.allowed_email_domains)
    team_share            = var.team_share_principal == "" ? "disabled" : var.team_share_principal
    builders_group        = length(var.builder_principals) == 0 ? "builder_principals" : join(", ", var.builder_principals)
    admin_contact         = var.admin_contact == "" ? "your platform admin" : var.admin_contact
  })
}

output "workgroup_plugin_json" {
  description = "agent-plugins.org plugin.json manifest for ./<org_slug>-vibe-workgroup (installable via `agy plugin install`)."
  value = jsonencode({
    "$schema"   = "https://antigravity.google/schemas/v1/plugin.json"
    name        = "${var.org_slug}-vibe-workgroup"
    displayName = "${upper(var.org_slug)} Vibe Workgroup"
    version     = "1.0.0"
    description = "Local-first PGlite defaults and ${var.org_slug} vibe-publisher configuration for ${var.allowed_email_domains[0]} builders."
    extensions = {
      antigravity = {
        companionPlugins = ["google-cloud-developer"]
      }
    }
  })
}
