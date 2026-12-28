package provider

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	certherder "github.com/bab3l/go-cert-herder"
)

// withCA has an issuer with a CA that signs. Certificates must depend on the CA.
func withCA(name string) string {
	return builtinIssuer(name) + `
resource "certherder_authority" "test" {
  issuer_id     = certherder_issuer.test.id
  method        = "generate"
  common_name   = "` + name + `"
  activate      = true
  force_destroy = true
}`
}

func certificate(name, domains, more string) string {
	return `
resource "certherder_certificate" "test" {
  name       = "` + name + `"
  issuer_id  = certherder_authority.test.issuer_id
  domains    = [` + domains + `]
  ` + more + `
}`
}

const certAddress = "certherder_certificate.test"

func TestAccCertificate(t *testing.T) {
	c := accClient(t)
	ca := withCA("certificate-test") + `
resource "certherder_consumer" "test" {
  name          = "certificate-test"
  name_patterns = ["**.certificate.test", "certificate.test"]
  profile_ids   = [certherder_profile.test.id]
  issuer_ids    = [certherder_issuer.test.id]
}
resource "certherder_profile" "test" {
  name          = "certificate-test"
  usage         = "server"
  key_type      = "ec256"
  name_patterns = ["**"]
}
resource "certherder_destination" "test" {
  name = "certificate-test"
  vault_kv = {
    address       = "http://vault:8200"
    mount         = "secret"
    path_template = "certs/{consumer}/{name}"
    auth = {
      method               = "approle"
      role_id              = "` + os.Getenv("ACC_VAULT_ROLE_ID") + `"
      secret_id_wo         = "` + os.Getenv("ACC_VAULT_SECRET_ID") + `"
      secret_id_wo_version = 1
    }
  }
}`
	minimal := ca + certificate("certificate-test", `"certificate.test"`, "")
	full := ca + certificate("certificate-test", `"certificate.test"`, `
  consumer_id          = certherder_consumer.test.id
  profile_id           = certherder_profile.test.id
  destination_ids      = [certherder_destination.test.id]
  metadata             = { team = "web" }
  renewal_enabled      = false
  renewal_lead_seconds = 86400
  sunset_at            = "2090-01-01T00:00:00+08:00"`)
	names := ca + certificate("certificate-test", `"certificate.test", "www.certificate.test"`, "")
	reordered := ca + certificate("certificate-test", `"www.certificate.test", "certificate.test"`, "")
	reading := full + `
data "certherder_certificate" "test" {
  name        = certherder_certificate.test.name
  consumer_id = certherder_consumer.test.id
}
data "certherder_trust_bundle" "test" {
  issuer_id = certherder_authority.test.issuer_id
}
data "certherder_version" "test" {}`

	var id, version string
	acceptance(t,
		resource.TestStep{Config: minimal, Check: all(remember(certAddress, &id), is(certAddress, "status", "issued"), is(certAddress, "sequence", "1"),
			is(certAddress, "provider_kind", "internal"), has(certAddress, "certificate_pem"), has(certAddress, "chain_pem"), has(certAddress, "not_after"),
			has(certAddress, "fingerprint"), has(certAddress, "serial"), noAttr(certAddress, "metadata.%"),
			resource.TestCheckResourceAttrWith(certAddress, "version_id", func(v string) error { version = v; return nil }))},
		noChanges(minimal),
		importing(certAddress),
		resource.TestStep{ // no new order
			Config: full, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(certAddress, plancheck.ResourceActionUpdate)}},
			Check: all(is(certAddress, "sequence", "1"), is(certAddress, "sunset_at", "2090-01-01T00:00:00+08:00"), is(certAddress, "metadata.team", "web"),
				delivered("certs/certificate-test/certificate-test")),
		},
		noChanges(full),
		importing(certAddress, "sunset_at"),
		importingAs(certAddress, "certificate-test", "sunset_at"),
		resource.TestStep{Config: reading, Check: all(
			resource.TestCheckResourceAttrPair("data.certherder_certificate.test", "certificate_pem", certAddress, "certificate_pem"),
			resource.TestCheckResourceAttrPair("data.certherder_trust_bundle.test", "pem", "certherder_authority.test", "chain_pem"),
			is("data.certherder_version.test", "api_version", "1.0"))},
		resource.TestStep{
			Config: minimal, ConfigPlanChecks: action(certAddress, plancheck.ResourceActionUpdate),
			Check: withID(certAddress, func(id string) error {
				o, _, err := c.CertificatesAPI.GetCertificate(context.Background(), id).Execute()
				if err != nil {
					return err
				}
				cleared := o.ConsumerId == nil && o.ProfileId == nil && len(o.DestinationIds) == 0 && len(o.GetMetadata()) == 0 && o.RenewalLeadSeconds == nil &&
					o.SunsetAt == nil && o.RenewalEnabled
				return equal("everything optional is cleared", cleared, true)
			}),
		},
		resource.TestStep{ // the server renews: nothing to do for Terraform
			PreConfig: must(t, func(ctx context.Context) error { return renew(ctx, c, id) }),
			Config:    minimal, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			Check: all(is(certAddress, "sequence", "2"), resource.TestCheckResourceAttrWith(certAddress, "version_id", func(v string) error {
				if v == version {
					return errors.New("still the old version")
				}
				return nil
			})),
		},
		resource.TestStep{
			Config: names, ConfigPlanChecks: action(certAddress, plancheck.ResourceActionUpdate),
			Check: all(is(certAddress, "sequence", "3"), withID(certAddress, func(v string) error { return equal("ID", v, id) })),
		},
		noChanges(names),
		resource.TestStep{Config: reordered, ConfigPlanChecks: action(certAddress, plancheck.ResourceActionUpdate), Check: is(certAddress, "sequence", "3")},
		resource.TestStep{
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.CertificatesAPI.DeleteCertificate(ctx, id).Execute()
				return err
			}),
			Config: names, ConfigPlanChecks: action(certAddress, plancheck.ResourceActionCreate), Check: all(different(certAddress, &id), is(certAddress, "sequence", "1")),
		},
	)
}

// delivered waits until the server has written to Vault, for which it needs the destination's secret.
func delivered(path string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for {
			_, err := vaultRead(path)
			if err == nil || !sleep(ctx, 200*time.Millisecond) {
				return err
			}
		}
	}
}

func renew(ctx context.Context, c *certherder.Client, id string) error {
	job, _, err := c.CertificatesAPI.IssueCertificate(ctx, id).Execute()
	if err != nil {
		return err
	}
	_, err = c.WaitForJob(ctx, job.Id)
	return err
}

func TestAccCertificateVaultPKI(t *testing.T) {
	accClient(t)
	config := func(role string) string {
		return `
resource "certherder_issuer" "test" {
  name          = "certificate-vault"
  force_destroy = true
  vault_pki = {
    address = "http://vault:8200"
    role    = "` + role + `"
    auth = {
      method               = "approle"
      role_id              = "` + os.Getenv("ACC_VAULT_ROLE_ID") + `"
      secret_id_wo         = "` + os.Getenv("ACC_VAULT_SECRET_ID") + `"
      secret_id_wo_version = 1
    }
  }
}
resource "certherder_certificate" "test" {
  name      = "certificate-vault"
  issuer_id = certherder_issuer.test.id
  domains   = ["vault.test"]
}`
	}
	acceptance(t,
		resource.TestStep{Config: config("web"), Check: all(is(certAddress, "status", "issued"), is("certherder_issuer.test", "vault_pki.mount", "pki"))},
		noChanges(config("web")),
		importing("certherder_issuer.test", "force_destroy", "vault_pki.auth.secret_id_wo_version"),
	)
}

func TestAccCertificateManual(t *testing.T) {
	accClient(t)
	const config = `
resource "certherder_certificate" "test" {
  name          = "certificate-manual"
  provider_kind = "manual"
  domains       = ["manual.test"]
}`
	acceptance(t,
		resource.TestStep{Config: config, Check: all(is(certAddress, "status", "draft"), noAttr(certAddress, "version_id"))},
		noChanges(config),
	)
}

func TestAccCertificateNoWait(t *testing.T) {
	accClient(t)
	config := withCA("certificate-no-wait") + certificate("certificate-no-wait", `"no-wait.test"`, "wait_for_issue = false")
	acceptance(t,
		resource.TestStep{Config: config, Check: has(certAddress, "status")},
		noChanges(config),
	)
}

// An order that fails after a change is owed: the next apply makes it again, on the same certificate.
func TestAccCertificateFailedChange(t *testing.T) {
	accClient(t)
	const name = "certificate-failed-change"
	config := func(domains string, more string) string {
		return withCA(name) + `
resource "certherder_issuer" "broken" {
  name  = "` + name + `-broken"
  acme  = { directory_url = "` + os.Getenv("VAULT_ADDR") + `/no-acme-here" }
}
resource "certherder_certificate" "test" {
  name           = "` + name + `"
  domains        = [` + domains + `]
  ` + more + `
  depends_on     = [certherder_authority.test]
}`
	}
	good := config(`"failed.test"`, "issuer_id = certherder_issuer.test.id")
	bad := config(`"failed.test"`, "issuer_id = certherder_issuer.broken.id\n  challenge_type = \"http-01\"")
	var id string
	acceptance(t,
		resource.TestStep{Config: good, Check: remember(certAddress, &id)},
		resource.TestStep{Config: bad, ExpectError: matching(`the order failed.*tries again at`)},
		resource.TestStep{ // still owed
			Config: bad, PlanOnly: true, ExpectNonEmptyPlan: true,
		},
		resource.TestStep{
			Config: good, ConfigPlanChecks: action(certAddress, plancheck.ResourceActionUpdate),
			Check: all(is(certAddress, "status", "issued"), is(certAddress, "sequence", "2"), withID(certAddress, func(v string) error { return equal("ID", v, id) })),
		},
		noChanges(good),
	)
}

// Vault gets what the ephemeral resource reads, and the certificate that was delivered fits it.
func TestAccPrivateKey(t *testing.T) {
	accClient(t)
	config := `
provider "vault" {
  address          = "` + os.Getenv("VAULT_ADDR") + `"
  skip_child_token = true
}` + withCA("private-key") + certificate("private-key", `"key.test"`, "") + `
ephemeral "certherder_certificate_private_key" "test" {
  certificate_id = certherder_certificate.test.id
}
resource "vault_kv_secret_v2" "test" {
  mount = "secret"
  name  = "private-key-test"
  data_json_wo = jsonencode({
    key         = ephemeral.certherder_certificate_private_key.test.private_key_pem
    certificate = ephemeral.certherder_certificate_private_key.test.certificate_pem
  })
  data_json_wo_version = certherder_certificate.test.sequence
}
ephemeral "random_password" "api" {
  length  = 48
  special = false
}
resource "certherder_credential" "test" {
  name              = "private-key-test"
  role              = "viewer"
  expires_at        = "2098-01-01T00:00:00Z"
  secret_wo         = ephemeral.random_password.api.result
  secret_wo_version = 1
}
resource "vault_kv_secret_v2" "api" {
  mount = "secret"
  name  = "api-key-test"
  data_json_wo = jsonencode({
    api_key = "ch_${certherder_credential.test.key_id}.${ephemeral.random_password.api.result}"
  })
  data_json_wo_version = certherder_credential.test.secret_wo_version
}`
	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		ExternalProviders: map[string]resource.ExternalProvider{
			"vault": {Source: "hashicorp/vault", VersionConstraint: "~> 5.0"}, "random": {Source: "hashicorp/random", VersionConstraint: "~> 3.7"},
		},
		Steps: []resource.TestStep{{
			Config: config,
			Check: resource.TestCheckResourceAttrWith(certAddress, "certificate_pem", func(certificate string) error {
				stored, err := vaultRead("private-key-test")
				if err != nil {
					return err
				}
				if b, _ := pem.Decode([]byte(stored["key"].(string))); b == nil {
					return errors.New("no private key in Vault")
				}
				if err := equal[any]("certificate", stored["certificate"], certificate); err != nil {
					return err
				}
				api, err := vaultRead("api-key-test")
				if err != nil {
					return err
				}
				// The random password was made for this apply only, and so the two uses of it must agree.
				client, err := certherder.New(os.Getenv("CERTHERDER_URL"), api["api_key"].(string))
				if err != nil {
					return err
				}
				_, _, err = client.CertificatesAPI.ListCertificates(context.Background()).Execute()
				return err
			}),
		}, noChanges(config)},
	})
}

func vaultRead(name string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, os.Getenv("VAULT_ADDR")+"/v1/secret/data/"+name, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", os.Getenv("VAULT_TOKEN"))
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Vault says %s", resp.Status)
	}
	return decodeVault(resp.Body)
}

func decodeVault(r io.Reader) (map[string]any, error) {
	var out struct {
		Data struct{ Data map[string]any }
	}
	err := json.NewDecoder(r).Decode(&out)
	return out.Data.Data, err
}
