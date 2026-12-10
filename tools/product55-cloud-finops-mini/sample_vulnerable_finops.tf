resource "aws_ebs_volume" "orphan_gp2" {
  availability_zone = "us-east-1a"
  size              = 600
  type              = "gp2"
}

resource "aws_s3_bucket" "raw_logs" {
  bucket = "corp-raw-logs-no-lifecycle"
}

resource "aws_nat_gateway" "expensive_nat" {
  subnet_id = "subnet-111"
}

resource "aws_instance" "idle_gpu" {
  ami           = "ami-0123456789"
  instance_type = "g5.4xlarge"
}

resource "aws_cloudwatch_log_group" "forever_logs" {
  name = "/aws/app/forever"
}
