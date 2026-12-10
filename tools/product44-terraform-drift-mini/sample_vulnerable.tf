terraform {
  backend "s3" {
    bucket = "acme-unencrypted-tfstate"
    key    = "prod/terraform.tfstate"
    region = "us-east-1"
  }
}

resource "aws_db_instance" "primary" {
  identifier = "prod-primary"
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = "app-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

output "api_secret" {
  value = "placeholder"
}
