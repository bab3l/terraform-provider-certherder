// Command terraform-provider-certherder is the Terraform provider for cert-herder.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/bab3l/terraform-provider-certherder/internal/provider"
)

//go:generate terraform fmt -recursive ./examples/
//go:generate go tool tfplugindocs generate --provider-name certherder

// version is set by GoReleaser.
var version = "dev"

func main() {
	debug := flag.Bool("debug", false, "run with support for debuggers such as delve")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/bab3l/certherder",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
