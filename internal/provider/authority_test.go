package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	certherder "github.com/bab3l/go-cert-herder"
)

func builtinIssuer(name string) string {
	return `
resource "certherder_issuer" "test" {
  name          = "` + name + `"
  builtin       = { crl_base_url = "http://crl.test" }
  force_destroy = true
}`
}

// caID returns the import ID of a CA.
func caID(address string) resource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		r := s.RootModule().Resources[address].Primary
		return r.Attributes["issuer_id"] + "/" + r.ID, nil
	}
}

func importingCA(address string, ignore ...string) resource.TestStep {
	s := importing(address, append(ignore, "method", "lifetime_seconds", "root_lifetime_seconds", "same_root_as", "force_destroy")...)
	s.ImportStateIdFunc = caID(address)
	return s
}

func TestAccAuthorityGenerate(t *testing.T) {
	c := accClient(t)
	const first, second = "certherder_authority.first", "certherder_authority.second"
	config := func(settings, more string) string {
		return builtinIssuer("authority-generate") + `
resource "certherder_authority" "first" {
  issuer_id     = certherder_issuer.test.id
  method        = "generate"
  common_name   = "Generate First"
  ` + settings + `
}` + more
	}
	const rotated = `
resource "certherder_authority" "second" {
  issuer_id           = certherder_issuer.test.id
  method              = "generate"
  common_name         = "Generate Second"
  organization        = "Tests"
  country             = "AU"
  key_type            = "ec256"
  same_root_as        = certherder_authority.first.id
  lifetime_seconds    = 86400
  permitted_dns_names = ["second.test"]
  activate            = true
  force_destroy       = true
}
data "certherder_authority" "active" {
  issuer_id  = certherder_issuer.test.id
  depends_on = [certherder_authority.second]
}`
	ready := config("", "")
	active := config("activate = true", "")
	forced := config("activate = true\n  force_destroy = true", "")
	both := config("activate = true\n  force_destroy = true", rotated)
	var issuer, id string
	acceptance(t,
		resource.TestStep{Config: ready, Check: all(remember("certherder_issuer.test", &issuer), remember(first, &id), is(first, "state", "ready"),
			is(first, "key_type", "ec384"), is(first, "client_only", "false"), has(first, "certificate_pem"), has(first, "chain_pem"), has(first, "crl_url"))},
		noChanges(ready),
		resource.TestStep{
			Config: active, ConfigPlanChecks: action(first, plancheck.ResourceActionUpdate),
			Check: all(is(first, "state", "active"), withID(first, func(v string) error { return equal("ID", v, id) })),
		},
		noChanges(active),
		importingCA(first),
		resource.TestStep{Config: active, Destroy: true, ExpectError: matching(`force_destroy = true and apply`)},
		resource.TestStep{Config: forced, ConfigPlanChecks: action(first, plancheck.ResourceActionUpdate)},
		resource.TestStep{ // rotation: the first CA retires, which is no drift
			Config: both, ConfigPlanChecks: action(first, plancheck.ResourceActionNoop),
			Check: all(is(second, "state", "active"), is(second, "permitted_dns_names.#", "1"), is(second, "country", "AU"),
				resource.TestCheckResourceAttrPair("data.certherder_authority.active", "id", second, "id"),
				is("data.certherder_authority.active", "common_name", "Generate Second")),
		},
		resource.TestStep{
			Config: both, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			Check: is(first, "state", "retired"),
		},
		importingCA(second),
		resource.TestStep{ // someone deletes the retired one, and it is made again, but so is what depends on it
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.BuiltInCAAPI.DeleteAuthority(ctx, issuer, id).Force(true).Execute()
				return err
			}),
			Config: both, ConfigPlanChecks: action(first, plancheck.ResourceActionCreate), Check: different(first, &id),
		},
	)
}

func TestAccAuthorityReplace(t *testing.T) {
	accClient(t)
	const address = "certherder_authority.test"
	config := func(name string) string {
		return builtinIssuer("authority-replace") + `
resource "certherder_authority" "test" {
  issuer_id     = certherder_issuer.test.id
  method        = "generate"
  common_name   = "` + name + `"
  force_destroy = true
}`
	}
	var id string
	acceptance(t,
		resource.TestStep{Config: config("Replace One"), Check: remember(address, &id)},
		resource.TestStep{
			Config: config("Replace Two"), ConfigPlanChecks: action(address, plancheck.ResourceActionDestroyBeforeCreate),
			Check: all(different(address, &id), is(address, "common_name", "Replace Two")),
		},
	)
}

func TestAccAuthorityCSR(t *testing.T) {
	c := accClient(t)
	const address = "certherder_authority.test"
	root := testCA(t)
	signed := filepath.Join(t.TempDir(), "signed.pem")
	config := func(more string) string {
		return builtinIssuer("authority-csr") + `
resource "certherder_authority" "test" {
  issuer_id     = certherder_issuer.test.id
  method        = "csr"
  common_name   = "Wanted"
  activate      = true
  force_destroy = true
  ` + more + `
}`
	}
	pending, complete := config(""), config(`signed_certificate_pem = file(`+quoted(signed)+`)`)
	var issuer, id string
	acceptance(t,
		resource.TestStep{Config: pending, Check: all(remember("certherder_issuer.test", &issuer), remember(address, &id), is(address, "state", "pending"),
			has(address, "csr_pem"), noAttr(address, "certificate_pem"))},
		noChanges(pending),
		resource.TestStep{
			PreConfig: must(t, func(ctx context.Context) error {
				o, err := getAuthority(ctx, c, issuer, id)
				if err != nil {
					return err
				}
				csr, err := x509.ParseCertificateRequest(blocks(o.GetCsrPem())[0])
				if err != nil {
					return err
				}
				out := &ca{}
				out.sign(t, "Signed", csr.PublicKey.(*ecdsa.PublicKey), root)
				return os.WriteFile(signed, []byte(out.chainPEM), 0o600)
			}),
			Config: complete, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: all(is(address, "state", "active"), noAttr(address, "csr_pem"), has(address, "certificate_pem"),
				withID(address, func(v string) error { return equal("ID", v, id) })),
		},
		noChanges(complete),
	)
}

func TestAccAuthorityImport(t *testing.T) {
	accClient(t)
	const address = "certherder_authority.test"
	mine := newCA(t, "Mine", testCA(t))
	config := func(version int) string {
		return builtinIssuer("authority-import") + fmt.Sprintf(`
resource "certherder_authority" "test" {
  issuer_id                  = certherder_issuer.test.id
  method                     = "import"
  signed_certificate_pem     = %s
  private_key_pem_wo         = %s
  private_key_pem_wo_version = %d
  activate                   = true
  force_destroy              = true
}`, quoted(mine.chainPEM), quoted(mine.keyPEM), version)
	}
	var id string
	acceptance(t,
		resource.TestStep{Config: config(1), Check: all(remember(address, &id), is(address, "state", "active"), is(address, "common_name", "Mine"),
			is(address, "organization", "Tests"), is(address, "key_type", "ec384"), noAttr(address, "private_key_pem_wo"))},
		noChanges(config(1)),
		importingCA(address, "signed_certificate_pem", "private_key_pem_wo_version"),
		resource.TestStep{
			Config: config(2), ConfigPlanChecks: action(address, plancheck.ResourceActionDestroyBeforeCreate), Check: different(address, &id),
		},
	)
}

// After an import, the first plan takes over what the server does not know, and replaces nothing.
func TestAccAuthorityAdopt(t *testing.T) {
	c := accClient(t)
	ctx := t.Context()
	issuer, _, err := c.IssuersAPI.CreateIssuer(ctx).IssuerInput(certherder.IssuerInput{
		Name: "authority-adopt", Type: certherder.ISSUERTYPE_BUILTIN, Config: &certherder.IssuerConfig{},
	}).Execute()
	if err != nil {
		t.Fatal(err)
	}
	active, lifetime := true, int64(864000)
	o, _, err := c.BuiltInCAAPI.CreateAuthority(ctx, issuer.Id).AuthorityInput(certherder.AuthorityInput{
		Method: certherder.AUTHORITYMETHOD_GENERATE, Subject: &certherder.AuthoritySubject{CommonName: "Adopted"}, LifetimeSeconds: &lifetime, Activate: &active,
	}).Execute()
	if err != nil {
		t.Fatal(err)
	}
	const address = "certherder_authority.test"
	config := fmt.Sprintf(`
import {
  to = certherder_issuer.test
  id = %q
}
import {
  to = certherder_authority.test
  id = "%s/%s"
}
resource "certherder_authority" "test" {
  issuer_id        = certherder_issuer.test.id
  method           = "generate"
  common_name      = "Adopted"
  lifetime_seconds = 864000
  activate         = true
  force_destroy    = true
}`, issuer.Id, issuer.Id, o.Id) + builtinIssuer("authority-adopt")
	acceptance(t,
		resource.TestStep{Config: config, Check: all(withID(address, func(v string) error { return equal("ID", v, o.Id) }), is(address, "method", "generate"))},
		noChanges(config),
	)
}
