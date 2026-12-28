# A public CA
resource "certherder_issuer" "letsencrypt" {
  name = "letsencrypt"
  acme = {
    directory_url = "https://acme-v02.api.letsencrypt.org/directory"
    contact_email = "ops@example.com"
  }
}

# cert-herder's own CA. It needs a certherder_authority too.
resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = { crl_base_url = "http://crl.example.com" }
}

# The PKI engine of Vault
variable "vault_secret_id" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "certherder_issuer" "vault" {
  name = "vault"
  vault_pki = {
    address = "https://vault.example.com"
    mount   = "pki"
    role    = "web"
    auth = {
      method               = "approle"
      role_id              = "5f0c7a3e-1d0f-4a55-9a83-0d0f7d1c2b3a"
      secret_id_wo         = var.vault_secret_id
      secret_id_wo_version = 1
    }
  }
}
