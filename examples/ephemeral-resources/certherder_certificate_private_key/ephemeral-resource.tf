data "certherder_certificate" "www" {
  name = "www"
}

ephemeral "certherder_certificate_private_key" "www" {
  certificate_id = data.certherder_certificate.www.id
}

# A write-only attribute of another provider takes the key. The version is the certificate's, so that a renewal is passed on.
resource "vault_kv_secret_v2" "www" {
  mount = "secret"
  name  = "certs/www"
  data_json_wo = jsonencode({
    certificate = "${ephemeral.certherder_certificate_private_key.www.certificate_pem}${ephemeral.certherder_certificate_private_key.www.chain_pem}"
    private_key = ephemeral.certherder_certificate_private_key.www.private_key_pem
  })
  data_json_wo_version = data.certherder_certificate.www.sequence
}
