terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.62.0"
    }
  }

  backend "s3" {
    bucket  = "prod-tfstate-encrypted"
    key     = "network/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "= 5.13.0"
}

module "eks" {
  source = "git::https://github.com/acme-corp/tf-eks.git?ref=0123456789abcdef0123456789abcdef01234567"
}
