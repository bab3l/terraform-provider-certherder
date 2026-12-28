resource "certherder_consumer" "web" {
  name          = "web"
  name_patterns = ["www.example.com", "*.web.example.com"]
  profile_ids   = [certherder_profile.server.id]
  issuer_ids    = [certherder_issuer.internal.id]
}

resource "certherder_profile" "server" {
  name          = "server"
  usage         = "server"
  key_type      = "ec256"
  name_patterns = ["**.example.com"]
}

resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = {}
}
