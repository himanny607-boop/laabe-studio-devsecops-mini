# Sample Terraform file for TerraformGuard Mini demo

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

resource "aws_security_group" "demo_sg" {
  name = "demo-public-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "demo_bucket" {
  bucket = "demo-public-bucket"
  acl    = "public-read"
}

resource "aws_ebs_volume" "demo_disk" {
  availability_zone = "us-east-1a"
  size              = 50
  encrypted         = false
}

resource "aws_db_instance" "demo_db" {
  identifier          = "demo-postgres"
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
  master_credential   = "PlaintextDemoCred99!"
}

resource "aws_instance" "demo_app" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}

resource "aws_iam_policy" "demo_admin" {
  name = "demo-wild-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
