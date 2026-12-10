# Hardened Cloudflare sample fixture for CloudflareWAF Mini (0 findings expected)

resource "cloudflare_ruleset" "waf_custom" {
  zone_id = "demo_zone"
  phase   = "http_request_firewall_custom"
  rules {
    action     = "block"
    expression = "http.request.uri.path contains \"/admin\" and not ip.src in {203.0.113.0/24}"
  }
}

resource "cloudflare_access_policy" "corp_only" {
  name     = "Corp Access"
  decision = "allow"
  include {
    email_domain = ["corp.example.com"]
  }
}

resource "cloudflare_zone_settings_override" "strong_tls" {
  zone_id = "demo_zone"
  settings {
    ssl              = "strict"
    min_tls_version  = "1.2"
    always_use_https = "on"
  }
}

resource "cloudflare_zone_dnssec" "dnssec" {
  zone_id = "demo_zone"
  status  = "active"
}

resource "cloudflare_record" "api" {
  zone_id = "demo_zone"
  name    = "api.example.com"
  type    = "A"
  proxied = true
}

resource "cloudflare_worker_script" "auth_worker" {
  name = "auth-worker"
  plain_text_binding {
    name = "ENVIRONMENT"
    text = "production"
  }
}
