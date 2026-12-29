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

  # Fails the apply if the CA does not issue the certificate. Without this, that is only a warning.
  lifecycle {
    postcondition {
      condition     = self.version_id != null
      error_message = "The certificate was not issued. Apply again to order it again."
    }
  }
}

output "www_expires" {
  value = certherder_certificate.www.not_after
}
