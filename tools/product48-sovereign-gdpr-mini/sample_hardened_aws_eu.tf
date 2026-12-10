provider "aws" {
  region = "eu-central-1"
}

resource "aws_kms_key" "eu_pii" {
  enable_key_rotation = true
  policy              = "{\"Principal\":{\"AWS\":\"arn:aws:iam::111122223333:role/eu-app\"}}"
}

resource "aws_s3_bucket" "eu_users" {
  bucket = "eu-sovereign-users-exports"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "eu_users_sse" {
  bucket = aws_s3_bucket.eu_users.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.eu_pii.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "eu_users_pab" {
  bucket                  = aws_s3_bucket.eu_users.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "eu_users_lc" {
  bucket = aws_s3_bucket.eu_users.id
  rule {
    id     = "gdpr-180d"
    status = "Enabled"
    expiration {
      days = 180
    }
  }
}

resource "aws_db_instance" "eu_core" {
  identifier        = "eu-core-db"
  storage_encrypted = true
  kms_key_id        = aws_kms_key.eu_pii.arn
  replica_region    = "eu-west-1"
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/app/eu-api"
  retention_in_days = 180
}
