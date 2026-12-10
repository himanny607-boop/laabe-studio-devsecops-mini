resource "aws_ebs_volume" "app_gp3" {
  availability_zone = "us-east-1a"
  size              = 200
  type              = "gp3"
}

resource "aws_volume_attachment" "app_attach" {
  volume_id   = aws_ebs_volume.app_gp3.id
  instance_id = aws_instance.app_spot.id
}

resource "aws_s3_bucket" "managed_logs" {
  bucket = "corp-managed-logs"
}

resource "aws_s3_bucket_lifecycle_configuration" "managed_lc" {
  bucket = aws_s3_bucket.managed_logs.id
}

resource "aws_vpc_endpoint" "s3_ep" {
  service_name = "com.amazonaws.us-east-1.s3"
}

resource "aws_nat_gateway" "nat_with_ep" {
  subnet_id = "subnet-111"
}

resource "aws_instance" "app_spot" {
  ami           = "ami-0123456789"
  instance_type = "g5.xlarge"
  instance_market_options {
    market_type = "spot"
  }
  tags = {
    cost_center = "CC-100"
    owner       = "finops"
    environment = "prod"
  }
}

resource "aws_cloudwatch_log_group" "bounded_logs" {
  name              = "/aws/app/bounded"
  retention_in_days = 30
}
