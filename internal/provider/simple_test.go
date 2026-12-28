package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	certherder "github.com/bab3l/go-cert-herder"
)

func TestAccProfile(t *testing.T) {
	c := accClient(t)
	const address = "certherder_profile.test"
	const minimal = `
resource "certherder_profile" "test" {
  name          = "profile-test"
  usage         = "server"
  key_type      = "ec256"
  name_patterns = ["**.profile.test"]
}`
	const full = `
resource "certherder_profile" "test" {
  name                 = "profile-test-2"
  usage                = "both"
  key_type             = "ec384"
  name_patterns        = ["**.profile.test", "profile.test"]
  lifetime_seconds     = 86400
  renewal_lead_seconds = 3600
  reuse_key            = true
}
data "certherder_profile" "test" {
  name = certherder_profile.test.name
}`
	var id string
	acceptance(t,
		resource.TestStep{Config: minimal, Check: all(remember(address, &id), is(address, "reuse_key", "false"), noAttr(address, "lifetime_seconds"))},
		noChanges(minimal),
		resource.TestStep{
			Config: full, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: all(is(address, "lifetime_seconds", "86400"), is("data.certherder_profile.test", "renewal_lead_seconds", "3600"),
				is("data.certherder_profile.test", "reuse_key", "true")),
		},
		noChanges(full),
		importing(address),
		importingAs(address, "profile-test-2"),
		resource.TestStep{
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: withID(address, func(id string) error {
				o, err := getProfile(context.Background(), c, id)
				if err != nil {
					return err
				}
				return equal("lifetime and lead are cleared", o.LifetimeSeconds == nil && o.RenewalLeadSeconds == nil && !o.ReuseKey, true)
			}),
		},
		resource.TestStep{
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.ProfilesAPI.DeleteProfile(ctx, id).Execute()
				return err
			}),
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: different(address, &id),
		},
	)
}

func TestAccDNSZone(t *testing.T) {
	c := accClient(t)
	const address = "certherder_dns_zone.test"
	const minimal = `
resource "certherder_dns_zone" "test" {
  domain         = "zone.test"
  hosted_zone_id = "Z0123456789"
}`
	const full = `
resource "certherder_dns_zone" "test" {
  domain         = "zone.test"
  hosted_zone_id = "Z9876543210"
  region         = "ap-southeast-2"
  role_arn       = "arn:aws:iam::123456789012:role/dns"
}
data "certherder_dns_zone" "test" {
  domain = certherder_dns_zone.test.domain
}`
	var id string
	acceptance(t,
		resource.TestStep{Config: minimal, Check: all(remember(address, &id), is(address, "dns_provider", "route53"))},
		noChanges(minimal),
		resource.TestStep{
			Config: full, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: is("data.certherder_dns_zone.test", "role_arn", "arn:aws:iam::123456789012:role/dns"),
		},
		noChanges(full),
		importing(address),
		importingAs(address, "zone.test"),
		resource.TestStep{
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: withID(address, func(id string) error {
				o, err := getDNSZone(context.Background(), c, id)
				if err != nil {
					return err
				}
				return equal("region and role", o.GetRegion()+o.GetRoleArn(), "")
			}),
		},
		resource.TestStep{
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.DNSZonesAPI.DeleteDNSZone(ctx, id).Execute()
				return err
			}),
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: different(address, &id),
		},
	)
}

func TestAccDestination(t *testing.T) {
	c := accClient(t)
	const address = "certherder_destination.test"
	minimal := `
resource "certherder_destination" "test" {
  name = "destination-test"
  vault_kv = {
    address       = "http://vault:8200"
    mount         = "secret"
    path_template = "certs/{name}"
    auth = {
      method           = "token"
      token_wo         = "first-token"
      token_wo_version = 1
    }
  }
}`
	full := `
resource "certherder_destination" "test" {
  name = "destination-test-2"
  vault_kv = {
    address       = "http://vault:8200/"
    mount         = "secret"
    path_template = "certs/{consumer}/{name}"
    namespace     = "team"
    ca_pem        = ` + quoted(testCA(t).pem) + `
    auth = {
      method               = "approle"
      mount                = "other-approle"
      role_id              = "role"
      secret_id_wo         = "first-secret-id"
      secret_id_wo_version = 1
    }
  }
}
data "certherder_destination" "test" {
  name = certherder_destination.test.name
}`
	var id string
	acceptance(t,
		resource.TestStep{Config: minimal, Check: all(remember(address, &id), noAttr(address, "vault_kv.auth.token_wo"))},
		noChanges(minimal),
		resource.TestStep{
			Config: full, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: all(is("data.certherder_destination.test", "vault_kv.auth.role_id", "role"),
				noAttr("data.certherder_destination.test", "vault_kv.auth.secret_id_wo_version"),
				is(address, "vault_kv.namespace", "team")),
		},
		noChanges(full),
		importing(address, "vault_kv.auth.secret_id_wo_version"),
		importingAs(address, "destination-test-2", "vault_kv.auth.secret_id_wo_version"),
		resource.TestStep{
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: withID(address, func(id string) error {
				o, err := getDestination(context.Background(), c, id)
				if err != nil {
					return err
				}
				return equal("cleared fields", o.Config.GetNamespace()+o.Config.GetCaPem()+o.Config.Auth.GetMount()+o.Config.Auth.GetRoleId(), "")
			}),
		},
		resource.TestStep{
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.DestinationsAPI.DeleteDestination(ctx, id).Execute()
				return err
			}),
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: different(address, &id),
		},
	)
}

func TestAccIssuer(t *testing.T) {
	c := accClient(t)
	const address = "certherder_issuer.test"
	const acme = `
resource "certherder_issuer" "test" {
  name = "issuer-test"
  acme = {
    directory_url       = "https://acme.test/directory"
    contact_email       = "ops@example.com"
    eab_key_id          = "key"
    eab_hmac_wo         = "c2VjcmV0LWhtYWMta2V5"
    eab_hmac_wo_version = 1
  }
}
data "certherder_issuer" "test" {
  name = certherder_issuer.test.name
}`
	const acmeMinimal = `
resource "certherder_issuer" "test" {
  name = "issuer-test"
  acme = {
    directory_url = "https://acme.test/directory"
  }
}`
	const acmeMoved = `
resource "certherder_issuer" "test" {
  name = "issuer-test"
  acme = {
    directory_url       = "https://acme2.test/directory"
    eab_key_id          = "key"
    eab_hmac_wo         = "c2VjcmV0LWhtYWMta2V5"
    eab_hmac_wo_version = 1
  }
}`
	const builtin = `
resource "certherder_issuer" "test" {
  name    = "issuer-test"
  builtin = { crl_base_url = "http://crl.test" }
}`
	const builtinMinimal = `
resource "certherder_issuer" "test" {
  name    = "issuer-test"
  builtin = {}
}`
	var id string
	acceptance(t,
		resource.TestStep{Config: acme, Check: all(remember(address, &id), is(address, "type", "acme"),
			is("data.certherder_issuer.test", "acme.eab_key_id", "key"), noAttr("data.certherder_issuer.test", "builtin"))},
		noChanges(acme),
		importing(address, "acme.eab_hmac_wo_version", "force_destroy"),
		importingAs(address, "issuer-test", "acme.eab_hmac_wo_version"),
		resource.TestStep{
			Config: acmeMinimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: withID(address, func(id string) error {
				o, err := getIssuer(context.Background(), c, id)
				if err != nil {
					return err
				}
				return equal("contact and key ID", o.Config.GetContactEmail()+o.Config.GetEabKeyId(), "")
			}),
		},
		noChanges(acmeMinimal),
		resource.TestStep{Config: acme, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate)},
		resource.TestStep{ // the server forgets the secret with another directory: it must get it again
			Config: acmeMoved, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
		},
		resource.TestStep{
			Config: builtin, ConfigPlanChecks: action(address, plancheck.ResourceActionDestroyBeforeCreate),
			Check: all(different(address, &id), is(address, "type", "builtin"), noAttr(address, "acme"), remember(address, &id)),
		},
		importing(address),
		resource.TestStep{Config: builtinMinimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate), Check: noAttr(address, "builtin.crl_base_url")},
		noChanges(builtinMinimal),
		resource.TestStep{
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.IssuersAPI.DeleteIssuer(ctx, id).Execute()
				return err
			}),
			Config: builtinMinimal, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: different(address, &id),
		},
	)
}

// A change by someone else between Terraform's refresh and its update must not be overwritten.
func TestAccConcurrentChange(t *testing.T) {
	c := accClient(t)
	config := func(domain string) string {
		return `
resource "certherder_consumer" "test" {
  name          = "concurrent-test"
  name_patterns = ["` + domain + `"]
}`
	}
	var id string
	acceptance(t,
		resource.TestStep{Config: config("a.test"), Check: remember("certherder_consumer.test", &id)},
		resource.TestStep{
			Config: config("b.test"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{planHook(func(ctx context.Context) error {
				_, _, err := c.ConsumersAPI.PatchConsumer(ctx, id).ConsumerPatch(certherder.ConsumerPatch{NamePatterns: []string{"c.test"}}).Execute()
				return err
			})}},
			ExpectError: matching(`Something else changed the object`),
		},
		resource.TestStep{Config: config("b.test"), Check: resource.TestCheckTypeSetElemAttr("certherder_consumer.test", "name_patterns.*", "b.test")},
	)
}

// planHook runs a change after the plan was made and before it is applied.
type planHook func(context.Context) error

func (f planHook) CheckPlan(ctx context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	resp.Error = f(ctx)
}
