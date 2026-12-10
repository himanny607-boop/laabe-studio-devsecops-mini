terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 4.0"
    }
  }

  backend "s3" {
    bucket = "unencrypted-tfstate"
    key    = "prod/terraform.tfstate"
    region = "us-east-1"
  }
}

module "unpinned_vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

module "loose_rds" {
  source  = "terraform-aws-modules/rds/aws"
  version = ">= 5.0.0"
}

module "mutable_git" {
  source = "git::https://github.com/example/tf-net.git?ref=main"
}

module "plaintext_http" {
  source = "http://insecure.example.com/mod.zip"
}

locals {
  leaked_aws_key = "AKIA1234567890ABCDEF"
}
