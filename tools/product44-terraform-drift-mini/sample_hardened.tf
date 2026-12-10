terraform {
  backend "s3" {
    bucket       = "acme-encrypted-tfstate"
    key          = "prod/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

resource "aws_db_instance" "primary" {
  identifier = "prod-primary"
  lifecycle {
    prevent_destroy = true
  }
}

output "api_secret_arn" {
  value     = "arn:aws:secretsmanager:us-east-1:111122223333:secret:api"
  sensitive = true
}
