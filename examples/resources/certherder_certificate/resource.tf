resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = {}
}

resource "certherder_authority" "internal" {
  issuer_id   = certherder_issuer.internal.id
  method      = "generate"
  common_name = "Example Issuing CA"
  activate    = true
}

resource "certherder_certificate" "www" {
  name = "www"
  # Through the CA, so that it is there before the certificate is ordered.
  issuer_id = certherder_authority.internal.issuer_id
  domains   = ["www.example.com", "example.com"]
  metadata  = { team = "web" }

  timeouts = {
    create = "15m"
  }
}

output "www_expires" {
  value = certherder_certificate.www.not_after
}
