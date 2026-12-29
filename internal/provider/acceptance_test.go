package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"

	certherder "github.com/bab3l/go-cert-herder"
)

// The acceptance tests need the servers that scripts/acceptance.sh starts.

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"certherder": providerserver.NewProtocol6WithError(New("test")()),
}

// acceptance runs steps in parallel with other tests, so names must be unique.
func acceptance(t *testing.T, steps ...resource.TestStep) {
	t.Helper()
	resource.ParallelTest(t, resource.TestCase{
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)},
		ProtoV6ProviderFactories: factories,
		Steps:                    steps,
	})
}

func accClient(t *testing.T) *certherder.Client {
	t.Helper()
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skip("needs the servers that scripts/acceptance.sh starts")
	}
	c, err := certherder.New(os.Getenv("CERT_HERDER_URL"), os.Getenv("CERT_HERDER_API_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// noChanges is a step that plans the configuration again and expects nothing to do.
func noChanges(config string) resource.TestStep {
	return resource.TestStep{
		Config:           config,
		ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
	}
}

func importing(address string, ignore ...string) resource.TestStep {
	return resource.TestStep{ResourceName: address, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: ignore}
}

func importingAs(address, id string, ignore ...string) resource.TestStep {
	s := importing(address, ignore...)
	s.ImportStateId = id
	return s
}

func action(address string, want plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, want)}}
}

func is(address, key, value string) resource.TestCheckFunc {
	return resource.TestCheckResourceAttr(address, key, value)
}

func noAttr(address, key string) resource.TestCheckFunc {
	return resource.TestCheckNoResourceAttr(address, key)
}

func has(address, key string) resource.TestCheckFunc {
	return resource.TestCheckResourceAttrSet(address, key)
}

func all(checks ...resource.TestCheckFunc) resource.TestCheckFunc {
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// withID passes the ID of a resource in the state to f, for example to change the object without Terraform.
func withID(address string, f func(id string) error) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		r, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("no %s in the state", address)
		}
		return f(r.Primary.ID)
	}
}

// remember stores the ID, for steps that need it later.
func remember(address string, id *string) resource.TestCheckFunc {
	return withID(address, func(v string) error { *id = v; return nil })
}

// different expects that the resource was replaced since id was remembered.
func different(address string, id *string) resource.TestCheckFunc {
	return withID(address, func(v string) error {
		if v == *id {
			return errors.New("the object is still the same")
		}
		return nil
	})
}

func matching(s string) *regexp.Regexp { return regexp.MustCompile(`(?s)` + s) }

// must runs a change without Terraform before a step.
func must(t *testing.T, f func(ctx context.Context) error) func() {
	return func() {
		t.Helper()
		if err := f(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func equal[T comparable](what string, got, want T) error {
	if got != want {
		return fmt.Errorf("%s: got %v, want %v", what, got, want)
	}
	return nil
}
