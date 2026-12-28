resource "certherder_profile" "server" {
  name                 = "server"
  usage                = "server"
  key_type             = "ec256"
  lifetime_seconds     = 90 * 24 * 3600
  renewal_lead_seconds = 30 * 24 * 3600
  name_patterns        = ["**.example.com"]
}
