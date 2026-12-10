# Hardened Vault HCL Fixture (SecretVault Mini — Zero Findings)
path "secret/data/app/prod/config" {
  capabilities = ["read"]
}

path "sys/raw/*" {
  capabilities = ["deny"]
}
