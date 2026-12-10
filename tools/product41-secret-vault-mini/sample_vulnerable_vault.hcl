# Vulnerable Vault HCL Fixture (SecretVault Mini)
path "*" {
  capabilities = ["create", "read", "update", "delete", "sudo"]
}

path "sys/policies/acl/*" {
  capabilities = ["create", "update", "delete"]
}

path "sys/raw/*" {
  capabilities = ["read"]
}

path "secret/*" {
  capabilities = ["read", "list", "delete"]
}
