provider "google" {
  region = "us-central1"
}

resource "google_storage_bucket" "eu_docs" {
  location                    = "US"
  uniform_bucket_level_access = false
}

resource "azurerm_resource_group" "eu_rg" {
  name     = "rg-eu-app"
  location = "eastus"
}

locals {
  telemetry_url = "https://api.segment.io/v1/t"
  webhook_url   = "http://export.vendor.invalid/push"
  tls_policy    = "TLSv1.0"
}
