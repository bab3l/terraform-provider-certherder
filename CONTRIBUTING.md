# Contributing

You need Go 1.26 or later, Terraform 1.11 or later, Docker for the acceptance tests, and golangci-lint 2.16.

## Checks

```sh
go vet ./... && go test -race ./... # includes the schema guard
golangci-lint run ./...
go mod tidy && go generate ./...    # must change nothing; writes docs/
scripts/examples.sh                 # terraform validate on the examples and the guides
scripts/licenses.sh                 # licences of the dependencies, for the release archives
scripts/acceptance.sh               # against a server and Vault in containers, with SQLite
DB=postgres scripts/acceptance.sh
```

`scripts/acceptance.sh` starts everything and removes it afterwards. `CERT_HERDER_IMAGE` selects the server's image, and
`ACC_RUN=TestAccConsumer` the tests. Without Go on the machine, it runs the tests in a container.

## How it is built

`internal/provider` has one file for each kind of object. Most are an `object` (`object.go`): a schema, and functions for
the API's operations. From it come the resource, with import and the check for changes by others, and the data source,
whose schema is derived from the resource's (`lookup.go`). Start a new one from `consumer.go` and `consumer_test.go`.

- Secrets are write-only arguments, made with `secretAttributes`. Validate them with `secretText`: the usual validators
  repeat the value in their message. `TestAccSecretsAreNotStored` searches everything that Terraform writes, so add
  every new secret to it.
- Creations go through `creating`: they run on if Terraform is interrupted, and a repeated request has the same
  `Idempotency-Key`, so that it cannot create two objects.
- An update sends every field, and clears those without a value: `""` for text, `[]` for lists, and `null` for the rest.
- An update sends the `revision` that Terraform last read. It is in the private state.
- Validate only what would otherwise give a confusing result. The server's messages are good.

Acceptance tests cover for each resource: create, plan without changes, update, clear, import, and removal by someone
else. They run in parallel on one server, so use unique names.

`docs/` is generated from the schemas, `examples/` and `templates/`. Do not change it by hand.

## Breaking changes

`TestSchemaGuard` compares the schemas with `internal/provider/testdata/schemas.json`, which has those of the last
release. If it fails, keep the old attribute. If the break is on purpose, say so in the changelog. Update the file in
that case, and for each release:

```sh
go test ./internal/provider -run TestSchemaGuard -update-schemas
```

## Releases

1. Update the schemas (above), and give the changelog's section its date.
2. Tag the commit on `main` as `v0.1.0`. The release workflow builds, signs and publishes it, and the Terraform registry
   takes it from there. It needs the secrets `GPG_PRIVATE_KEY` and `PASSPHRASE`
   in the environment `release`, and the key must be known to the registry. The workflow *Check signing key* tests both.
