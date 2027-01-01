resource "aws_security_group" "open_ssh" {
  name        = "scanner-fixture"
  description = "Deliberately open, never applied"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
