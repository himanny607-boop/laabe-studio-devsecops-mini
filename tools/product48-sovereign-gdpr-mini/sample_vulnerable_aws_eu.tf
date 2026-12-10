provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "eu_users" {
  bucket = "eu-users-raw-exports"
  acl    = "public-read"
}

resource "aws_s3_bucket_replication_configuration" "cross_border" {
  bucket             = aws_s3_bucket.eu_users.id
  destination_region = "us-west-2"
}

resource "aws_db_instance" "eu_core" {
  identifier        = "eu-core-db"
  storage_encrypted = false
  replica_region    = "us-east-2"
}

resource "aws_kms_key" "eu_pii" {
  enable_key_rotation = false
  policy              = "{\"Principal\":\"*\"}"
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/app/eu-api"
  retention_in_days = 1095
}
