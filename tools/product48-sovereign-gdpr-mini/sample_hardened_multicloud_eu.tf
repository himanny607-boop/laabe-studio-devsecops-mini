provider "google" {
  region = "europe-west3"
}

resource "google_storage_bucket" "eu_docs" {
  location                    = "europe-west3"
  uniform_bucket_level_access = true
  encryption {
    default_kms_key_name = "projects/eu-app/locations/europe-west3/keyRings/kr/cryptoKeys/eu-key"
  }
  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age = 180
    }
  }
}

resource "azurerm_resource_group" "eu_rg" {
  name     = "rg-eu-app"
  location = "germanywestcentral"
}

locals {
  telemetry_url = "https://eu-collector.analytics.example.com/v1/t"
  webhook_url   = "https://eu-export.partner.example.com/push"
  tls_policy    = "TLSv1.3"
}
