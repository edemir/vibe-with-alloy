# ============================================================================
# Housing Project Bootstrap (`housing/terraform/main.tf`, applied by `housing/bootstrap.sh`)
#
# Provisions a shared GCP Vibe Housing Project:
#   1. Pre-warmed AlloyDB & Cloud Run IAP Service Agents (`0s` propagation delay)
#   2. Project-scoped Org Policies blocking SA JSON keys & public VM IPs
#   3. Shared VPC + Cloud Run East-West DENY firewall + AlloyDB Auto-PSC Policy
#   4. Hierarchical Namespace GCS bucket (`<project_id>-vibe-state`, no public access)
#   5. Artifact Registry (`vibe-apps`)
#   6. `vibe-publisher` Cloud Run service (`sa-vibe-publisher`) + `sa-vibe-builder`: builders
#      hold ONLY `roles/run.invoker` on the publisher; it provisions & deploys server-side.
# ============================================================================

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.0.0"
    }
  }
}

provider "google" {
  project               = var.project_id
  billing_project       = var.project_id
  user_project_override = true
  region                = var.region
}

provider "google-beta" {
  project               = var.project_id
  billing_project       = var.project_id
  user_project_override = true
  region                = var.region
}

locals {
  state_bucket_name = var.state_bucket_name != "" ? var.state_bucket_name : "${var.project_id}-vibe-state"
  egress_subnet     = "vibe-egress-${var.region}"
  psc_subnet        = "vibe-psc-${var.region}"

  required_apis = [
    "alloydb.googleapis.com",
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "dns.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "iap.googleapis.com",
    "logging.googleapis.com",
    "networkconnectivity.googleapis.com",
    "orgpolicy.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "servicenetworking.googleapis.com",
    "storage.googleapis.com",
  ]
}

# 1. Enable Required GCP Services
resource "google_project_service" "apis" {
  for_each           = toset(local.required_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 2. Pre-Warmed AlloyDB & IAP Service Agents
resource "google_project_service_identity" "alloydb_sa" {
  provider   = google-beta
  project    = var.project_id
  service    = "alloydb.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "alloydb_vertex_user" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_project_service_identity.alloydb_sa.email}"
}

resource "google_project_service_identity" "iap_sa" {
  provider   = google-beta
  project    = var.project_id
  service    = "iap.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "iap_run_invoker" {
  project = var.project_id
  role    = "roles/run.invoker"
  member  = "serviceAccount:${google_project_service_identity.iap_sa.email}"
}

# 3. Project-Scoped Organization Policies (Zero Static Keys, Zero Public VMs)
resource "google_org_policy_policy" "disable_sa_key_creation" {
  count  = var.enforce_project_org_policies ? 1 : 0
  name   = "projects/${var.project_id}/policies/iam.disableServiceAccountKeyCreation"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_org_policy_policy" "disable_vm_external_ip" {
  count  = var.enforce_project_org_policies ? 1 : 0
  name   = "projects/${var.project_id}/policies/compute.vmExternalIpAccess"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      deny_all = "TRUE"
    }
  }
  depends_on = [google_project_service.apis]
}

# 4. Housing VPC + Zero East-West Lateral Movement Firewalls + Auto-PSC Policy
resource "google_compute_network" "vibe_vpc" {
  name                    = var.vpc_network_name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "cloudrun_egress" {
  name                     = local.egress_subnet
  ip_cidr_range            = var.egress_subnet_cidr
  region                   = var.region
  network                  = google_compute_network.vibe_vpc.id
  private_ip_google_access = true
}

resource "google_compute_subnetwork" "alloydb_psc" {
  name                     = local.psc_subnet
  ip_cidr_range            = var.psc_subnet_cidr
  region                   = var.region
  network                  = google_compute_network.vibe_vpc.id
  private_ip_google_access = true
}

resource "google_compute_firewall" "deny_east_west_pods" {
  name               = "vibe-deny-east-west-pods"
  network            = google_compute_network.vibe_vpc.name
  direction          = "EGRESS"
  priority           = 900
  source_ranges      = [var.egress_subnet_cidr]
  destination_ranges = [var.egress_subnet_cidr]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "allow_egress_to_alloydb_psc" {
  name               = "vibe-allow-cloudrun-to-alloydb-psc"
  network            = google_compute_network.vibe_vpc.name
  direction          = "EGRESS"
  priority           = 800
  source_ranges      = [var.egress_subnet_cidr]
  destination_ranges = [var.psc_subnet_cidr]

  allow {
    protocol = "tcp"
    ports    = ["5432", "5433"] # 5433 = AlloyDB connector / Auth Proxy server-side port
  }
}

resource "google_network_connectivity_service_connection_policy" "alloydb_psc" {
  name          = "vibe-alloydb-psc-${var.region}"
  location      = var.region
  service_class = "google-cloud-alloydb"
  description   = "Automated Private Service Connect endpoint allocation for AlloyDB Express slices."
  network       = google_compute_network.vibe_vpc.id

  psc_config {
    subnetworks = [google_compute_subnetwork.alloydb_psc.id]
  }

  depends_on = [google_project_service.apis]
}

resource "google_dns_managed_zone" "alloydb_psc" {
  name        = "vibe-alloydb-psc-${var.region}"
  dns_name    = "${var.region}.alloydb-psc.goog."
  description = "Private DNS zone mapping per-app AlloyDB Express pscDnsName records to auto-PSC IPs."
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.vibe_vpc.id
    }
  }

  depends_on = [google_project_service.apis]
}

# 5. Hierarchical Namespace GCS Bucket (Tenant Managed Folders)
resource "google_storage_bucket" "vibe_state" {
  name                        = local.state_bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  hierarchical_namespace {
    enabled = true
  }

  # Backstop for abandoned uploads (the publisher deletes staging objects after success).
  lifecycle_rule {
    condition {
      age            = 1
      matches_prefix = ["cloudbuild-staging/"]
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.apis]
}

# 6. Artifact Registry Repository (Immutable @sha256 App Containers)
resource "google_artifact_registry_repository" "vibe_apps" {
  location      = var.region
  repository_id = "vibe-apps"
  format        = "DOCKER"
  description   = "Immutable @sha256 vibe-coded application containers."
  depends_on    = [google_project_service.apis]
}

# 7. Service accounts: `sa-vibe-publisher` (runs the publisher) and `sa-vibe-builder` (runs builds)
data "google_project" "housing" {
  project_id = var.project_id
}

resource "google_service_account" "vibe_publisher" {
  account_id   = "sa-vibe-publisher"
  display_name = "Vibe Publisher (server-side provisioning & deploy)"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "vibe_builder" {
  account_id   = "sa-vibe-builder"
  display_name = "Vibe Cloud Build Image Builder (no storage access)"
  depends_on   = [google_project_service.apis]
}

# The default compute SA holds Editor by default; strip it so it is never an escalation path (Z3 T15).
resource "google_project_default_service_accounts" "deprivilege" {
  project        = var.project_id
  action         = "DEPRIVILEGE"
  restore_policy = "REVERT_AND_IGNORE_FAILURE"
  depends_on     = [google_project_service.apis]
}

# `sa-vibe-publisher`: everything builders used to need, held by ONE audited service.
resource "google_project_iam_member" "publisher_roles" {
  for_each = toset([
    "roles/alloydb.admin",
    "roles/alloydb.client",
    "roles/alloydb.databaseUser",
    "roles/iam.serviceAccountAdmin",
    "roles/run.admin",
    "roles/iap.admin",
    "roles/cloudbuild.builds.editor",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/logging.logWriter",
    "roles/logging.viewer",
    "roles/dns.admin",
    "roles/secretmanager.admin",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vibe_publisher.email}"
}

# Delegated grants: the publisher may only add/remove the per-app runtime roles (never Owner/Editor).
resource "google_project_iam_member" "publisher_delegated_grants" {
  project = var.project_id
  role    = "roles/resourcemanager.projectIamAdmin"
  member  = "serviceAccount:${google_service_account.vibe_publisher.email}"

  condition {
    title       = "vibe-runtime-roles-only"
    description = "Publisher may only grant the per-app runtime roles."
    expression  = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/alloydb.client', 'roles/alloydb.databaseUser', 'roles/aiplatform.user', 'roles/serviceusage.serviceUsageConsumer'])"
  }
}

resource "google_storage_bucket_iam_member" "publisher_bucket_admin" {
  bucket = google_storage_bucket.vibe_state.name
  role   = "roles/storage.admin"
  member = "serviceAccount:${google_service_account.vibe_publisher.email}"
}

# Signs V4 upload/download URLs with its own identity (no keys).
resource "google_service_account_iam_member" "publisher_self_token_creator" {
  service_account_id = google_service_account.vibe_publisher.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.vibe_publisher.email}"
}

resource "google_service_account_iam_member" "publisher_runs_builds_as_builder" {
  service_account_id = google_service_account.vibe_builder.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.vibe_publisher.email}"
}

# `sa-vibe-builder` ONLY pushes images. ZERO storage access: sources arrive via a per-object,
# sha256-pinned signed URL, so one tenant's build can never read another tenant's upload (Z3 T14).
resource "google_artifact_registry_repository_iam_member" "publisher_read" {
  location   = google_artifact_registry_repository.vibe_apps.location
  repository = google_artifact_registry_repository.vibe_apps.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.vibe_publisher.email}"
}

resource "google_artifact_registry_repository_iam_member" "builder_push" {
  location   = google_artifact_registry_repository.vibe_apps.location
  repository = google_artifact_registry_repository.vibe_apps.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.vibe_builder.email}"
}

resource "google_project_iam_member" "builder_logs" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.vibe_builder.email}"
}

# 8. The publisher service: private (IAM-gated) Cloud Run, reachable by builders with run.invoker.
locals {
  publisher_env = {
    VIBE_PROJECT_ID           = var.project_id
    VIBE_PROJECT_NUMBER       = data.google_project.housing.number
    VIBE_REGION               = var.region
    VIBE_STATE_BUCKET         = google_storage_bucket.vibe_state.name
    VIBE_VPC_NETWORK          = google_compute_network.vibe_vpc.name
    VIBE_VPC_SUBNET           = google_compute_subnetwork.cloudrun_egress.name
    VIBE_PSC_DNS_ZONE         = google_dns_managed_zone.alloydb_psc.name
    VIBE_PUBLISHER_SA         = google_service_account.vibe_publisher.email
    VIBE_BUILDER_SA           = google_service_account.vibe_builder.email
    VIBE_ALLOWED_DOMAINS      = join(",", var.allowed_email_domains)
    VIBE_TEAM_SHARE_PRINCIPAL = var.team_share_principal
  }
}

resource "google_cloud_run_v2_service" "publisher" {
  count                = var.publisher_image != "" ? 1 : 0
  name                 = "vibe-publisher"
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = false # Cloud Run must verify every caller's ID token (Z3 T11)
  deletion_protection  = false

  template {
    service_account                  = google_service_account.vibe_publisher.email
    timeout                          = "3600s"
    max_instance_request_concurrency = 20

    scaling {
      min_instance_count = 0
      max_instance_count = 5
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.vibe_vpc.id
        subnetwork = google_compute_subnetwork.cloudrun_egress.id
      }
    }

    containers {
      image = var.publisher_image

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
      }

      dynamic "env" {
        for_each = local.publisher_env
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  depends_on = [
    google_project_iam_member.publisher_roles,
    google_storage_bucket_iam_member.publisher_bucket_admin,
  ]
}

resource "google_cloud_run_v2_service_iam_member" "publisher_invokers" {
  for_each = var.publisher_image != "" ? toset(var.builder_principals) : toset([])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.publisher[0].name
  role     = "roles/run.invoker"
  member   = each.value
}
