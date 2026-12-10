# Hardened HashiCorp Vault server + least-privilege ACL policy sample
max_lease_ttl = "168h"
default_lease_ttl = "24h"

listener "tcp" {
  address       = "10.30.1.10:8200"
  tls_disable   = 0
  tls_cert_file = "/etc/vault/tls/vault.crt"
  tls_key_file  = "/etc/vault/tls/vault.key"
}

storage "raft" {
  path    = "/opt/vault/data"
  node_id = "vault-prod-1"
}

seal "awskms" {
  region     = "us-east-1"
  kms_key_id = "alias/vault-auto-unseal"
}

audit_device "file" {
  file_path = "/var/log/vault/audit.log"
  log_raw   = false
}

path "kv/data/prod/orders/db" {
  capabilities = ["read"]
}
