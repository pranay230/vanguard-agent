# Intentionally vulnerable Terraform fixture for VanguardAgent E2E testing.
# DO NOT apply to any real cloud account.

resource "aws_security_group" "open_ssh" {
  name        = "demo-open-ssh"
  description = "Allows SSH from anywhere (intentionally flawed)"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "vanguard-demo-insecure-bucket-12345"
}
