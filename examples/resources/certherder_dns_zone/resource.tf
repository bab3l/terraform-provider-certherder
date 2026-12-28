resource "certherder_dns_zone" "example" {
  domain         = "example.com"
  hosted_zone_id = "Z0123456789ABCDEFGHIJ"
  role_arn       = "arn:aws:iam::123456789012:role/cert-herder-dns"
}
