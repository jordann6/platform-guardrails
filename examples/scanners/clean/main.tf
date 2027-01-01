resource "aws_sqs_queue" "encrypted" {
  name                    = "scanner-fixture"
  sqs_managed_sse_enabled = true
}
