variable "vault_secret_id" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "certherder_destination" "vault" {
  name = "vault"
  vault_kv = {
    address       = "https://vault.example.com"
    mount         = "secret"
    path_template = "certs/{consumer}/{name}"
    auth = {
      method               = "approle"
      role_id              = "5f0c7a3e-1d0f-4a55-9a83-0d0f7d1c2b3a"
      secret_id_wo         = var.vault_secret_id
      secret_id_wo_version = 1 # change it to send another secret ID
    }
  }
}
