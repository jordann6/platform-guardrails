variable "admin_cidrs" {
  type = list(string)
}

resource "aws_security_group" "this" {
  name = "service"

  dynamic "ingress" {
    for_each = var.admin_cidrs
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }
}
