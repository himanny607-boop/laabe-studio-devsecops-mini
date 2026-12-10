# Vulnerable Cloudflare sample fixture for CloudflareWAF Mini (triggers CFZM001-CFZM003, CFZM005-CFZM008)

resource "cloudflare_ruleset" "waf_custom" {
  zone_id = "demo_zone"
  phase   = "http_request_firewall_custom"
  rules {
    action     = "skip"
    expression = "true"
  }
  rules {
    action     = "allow"
    expression = "true"
  }
}

resource "cloudflare_access_policy" "open_all" {
  name     = "Open Access"
  decision = "allow"
  include {
    everyone = true
  }
}

resource "cloudflare_zone_settings_override" "weak_tls" {
  zone_id = "demo_zone"
  settings {
    ssl              = "flexible"
    min_tls_version  = "1.0"
    always_use_https = "off"
  }
}

resource "cloudflare_zone_dnssec" "dnssec" {
  zone_id = "demo_zone"
  status  = "disabled"
}

resource "cloudflare_record" "api" {
  zone_id = "demo_zone"
  name    = "api.example.com"
  type    = "A"
  proxied = false
}

resource "cloudflare_worker_script" "auth_worker" {
  name = "auth-worker"
  plain_text_binding {
    name = "API_SECRET"
    text = "sk_live_exampledummysecret12345"
  }
}
