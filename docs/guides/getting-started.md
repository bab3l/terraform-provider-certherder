---
page_title: "Getting started: from an empty server to a certificate in Vault"
description: |-
  Set up the access for Terraform and Vault, order certificates and check that they arrived.
---

# Getting started

This ends with a public certificate and one from your own CA, both delivered to Vault and renewed by cert-herder.

You need:

- A cert-herder server, set up as in its
  [deployment guide](https://github.com/bab3l/cert-herder/blob/master/docs/deployment.md), and an API key with the role
  `admin`, made in step 5 there.
- HashiCorp Vault or OpenBao with HTTPS. The server must reach it.
- Terraform 1.11 or later, and the `vault` command with an administrator's token. Run Terraform from a machine that
  the server's `ALLOWED_NETWORKS` includes.
- For the public certificate: a DNS name whose [HTTP-01](https://github.com/bab3l/cert-herder/blob/master/docs/deployment.md#http-01)
  requests reach the server.

## 1. Access for cert-herder in Vault

The server needs a KV version 2 engine, a policy for its path and an AppRole. If there is no engine at `secret/`:

```sh
vault secrets enable -path=secret -version=2 kv
```

<!-- run: vault -->
```sh
vault policy write cert-herder - <<'EOT'
path "secret/data/certs/*" {
  capabilities = ["create", "read", "update"]
}
EOT
vault auth enable -max-lease-ttl=2160h approle    # skip if AppRole is already there
vault write auth/approle/role/cert-herder token_policies=cert-herder token_ttl=1h token_max_ttl=24h secret_id_ttl=2160h
```

The secret ID expires after 90 days: put [its rotation](https://github.com/bab3l/cert-herder/blob/master/docs/vault.md#rotate-the-secret-id)
in your calendar.

## 2. The configuration

Put this in `main.tf` in a new directory. Keep the state where your other state is kept; it has no private keys and no
secrets. Commit `.terraform.lock.hcl` too: it keeps the exact version of the provider until you upgrade.

```terraform
terraform {
  required_version = ">= 1.11"
  required_providers {
    certherder = {
      source  = "bab3l/certherder"
      version = "~> 0.1.1"
    }
  }
}

variable "cert_herder_url" {
  type = string # such as https://certs.example.com
}

variable "vault_address" {
  type = string # as the server reaches it, such as https://vault.example.com:8200
}

variable "vault_ca_file" {
  type    = string
  default = "" # the PEM file of Vault's CA, if the server does not trust it already
}

variable "vault_role_id" {
  type = string
}

variable "vault_secret_id" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "acme_directory" {
  type    = string
  default = "https://acme-staging-v02.api.letsencrypt.org/directory"
}

variable "acme_email" {
  type = string
}

variable "public_name" {
  type = string # a name whose HTTP-01 requests reach the server
}

# The API key comes from the environment variable CERT_HERDER_API_KEY.
provider "certherder" {
  url = var.cert_herder_url
}

resource "certherder_destination" "vault" {
  name = "vault"
  vault_kv = {
    address       = var.vault_address
    mount         = "secret"
    path_template = "certs/{name}"
    ca_pem        = var.vault_ca_file == "" ? null : file(var.vault_ca_file)
    auth = {
      method               = "approle"
      role_id              = var.vault_role_id
      secret_id_wo         = var.vault_secret_id
      secret_id_wo_version = 1 # change it to send another secret ID
    }
  }
}

# A CA of your own, for internal names. Its revocation list is served over plain HTTP.
resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = { crl_base_url = replace(var.cert_herder_url, "https://", "http://") }
}

resource "certherder_authority" "internal" {
  issuer_id   = certherder_issuer.internal.id
  method      = "generate"
  common_name = "Example Issuing CA"
  activate    = true

  lifecycle {
    prevent_destroy = true
  }
}

# A public CA. The default directory is Let's Encrypt's staging one, whose certificates nothing trusts.
resource "certherder_issuer" "public" {
  name = "public"
  acme = {
    directory_url = var.acme_directory
    contact_email = var.acme_email
  }
}

resource "certherder_certificate" "internal" {
  name            = "internal"
  issuer_id       = certherder_authority.internal.issuer_id
  domains         = ["app.example.internal"]
  destination_ids = [certherder_destination.vault.id]

  lifecycle {
    postcondition { # without this, a failed first order is only a warning
      condition     = self.version_id != null
      error_message = "The certificate was not issued. Apply again to order it again."
    }
  }
}

resource "certherder_certificate" "www" {
  name            = "www"
  issuer_id       = certherder_issuer.public.id
  challenge_type  = "http-01"
  domains         = [var.public_name]
  destination_ids = [certherder_destination.vault.id]

  lifecycle {
    postcondition {
      condition     = self.version_id != null
      error_message = "The certificate was not issued. Apply again to order it again."
    }
  }
}

output "expires" {
  value = {
    internal = certherder_certificate.internal.not_after
    www      = certherder_certificate.www.not_after
  }
}
```

## 3. Apply

Give Terraform the key and the settings. Values from `read` and `vault` stay out of the shell's history:

```sh
read -rs CERT_HERDER_API_KEY; export CERT_HERDER_API_KEY
export TF_VAR_cert_herder_url=https://certs.example.com
export TF_VAR_vault_address=https://vault.example.com:8200
export TF_VAR_acme_email=ops@example.com
export TF_VAR_public_name=www.example.com
```

<!-- run: vault-ids -->
```sh
TF_VAR_vault_role_id=$(vault read -field=role_id auth/approle/role/cert-herder/role-id)
TF_VAR_vault_secret_id=$(vault write -f -field=secret_id auth/approle/role/cert-herder/secret-id)
export TF_VAR_vault_role_id TF_VAR_vault_secret_id
```

If the server's certificate is from your own CA, such as Caddy's with `tls internal`, also
`export CERT_HERDER_CA_PEM="$(cat root.crt)"`. If Vault's is, set `TF_VAR_vault_ca_file` to its PEM file.

<!-- run: apply -->
```sh
terraform init
terraform apply
```

Check: the apply ends without an error, and `expires` shows two dates. A warning that the server's version is
untested is expected with cert-herder 0.4 and this provider.

## 4. Check the result

<!-- run: result -->
```sh
vault kv get -field=certificate secret/certs/internal | openssl x509 -noout -subject -enddate
vault kv get -field=certificate secret/certs/www | openssl x509 -noout -subject -enddate
terraform plan -detailed-exitcode
```

Both entries show a certificate (with `private_key` and `chain` next to it). Terraform does not wait for deliveries,
so give them a few seconds. The plan ends with exit code 0: nothing to change.

## 5. Go to production

The certificate from Let's Encrypt's staging CA is not trusted anywhere. When all works, set
`TF_VAR_acme_directory=https://acme-v02.api.letsencrypt.org/directory` and apply. A changed directory does not order
anything by itself: open the certificate `www` in the web interface and choose **Renew now**. Public CAs limit how
much you can order, so move only a few certificates at a time.

cert-herder renews by itself. Terraform then shows the new values, and changes nothing. A program reads its
certificate from Vault; give it a policy that can read only its own entry.
