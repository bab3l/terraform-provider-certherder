#!/usr/bin/env bash
# Runs the acceptance tests against a cert-herder server and a Vault server in containers, and removes them.
#
#   scripts/acceptance.sh                      # server with SQLite
#   DB=postgres scripts/acceptance.sh          # server with PostgreSQL
#   scripts/acceptance.sh -run TestAccConsumer # further arguments go to "go test"
#
# TF_ACC_TERRAFORM_PATH selects another Terraform than the one in PATH.
# Needs Docker, Terraform 1.11 or later, and Go; without Go, the tests run in a container that uses the
# caches GOCACHE and GOMODCACHE if they are set. KEEP=1 leaves the servers running.
set -euo pipefail
cd "$(dirname "$0")/.."

image=${CERT_HERDER_IMAGE:-ghcr.io/bab3l/cert-herder:0.3.0}
name=${ACC_NAME:-certherder-acc}-$$
db=${DB:-sqlite}

cleanup() {
	status=$?
	if [[ $status != 0 ]]; then
		docker logs --tail 40 "$name-server" >&2 || true
	fi
	[[ -n "${KEEP:-}" ]] && return
	docker rm -fv "$name"-{server,vault,postgres} >/dev/null 2>&1 || true
	docker network rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() {
	for _ in {1..120}; do
		"$@" >/dev/null 2>&1 && return
		sleep 0.5
	done
	echo "gave up waiting for: $*" >&2
	return 1
}

start() { docker run -d --network "$name" --name "$name-$1" --network-alias "$1" "${@:2}" >/dev/null; }
address() { echo "http://$(docker port "$name-$1" "$2/tcp" | head -1)"; }
vault() { docker exec -i "$name-vault" vault "$@"; }

docker network create "$name" >/dev/null

# --- Vault: a KV engine to deliver to, a CA, and an AppRole for both. The policy is from cert-herder's docs/vault.md.

VAULT_TOKEN=$(openssl rand -hex 16)
export VAULT_TOKEN
start vault --cap-add IPC_LOCK -p 127.0.0.1::8200 -e VAULT_DEV_ROOT_TOKEN_ID="$VAULT_TOKEN" -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
	-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="$VAULT_TOKEN" hashicorp/vault:1.18
wait_for vault status
{
	vault policy write cert-herder - <<-'EOF'
		path "secret/data/certs/*" { capabilities = ["create", "read", "update"] }
		path "pki/sign/web" { capabilities = ["update"] }
		path "pki/revoke" { capabilities = ["update"] }
	EOF
	vault auth enable approle
	vault write auth/approle/role/cert-herder token_policies=cert-herder token_ttl=1h
	vault secrets enable pki
	vault secrets tune -max-lease-ttl=87600h pki
	vault write pki/config/urls crl_distribution_points=http://vault:8200/v1/pki/crl
	vault write pki/root/generate/internal common_name="Acceptance Root" ttl=87600h
	vault write pki/roles/web allow_any_name=true use_csr_common_name=false use_csr_sans=false key_type=any max_ttl=2160h
} >/dev/null
VAULT_ADDR=$(address vault 8200)
ACC_VAULT_ROLE_ID=$(vault read -field=role_id auth/approle/role/cert-herder/role-id)
ACC_VAULT_SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/cert-herder/secret-id)
export VAULT_ADDR ACC_VAULT_ROLE_ID ACC_VAULT_SECRET_ID

# --- cert-herder

settings=()
if [[ "$db" == postgres ]]; then
	start postgres -e POSTGRES_USER=ch -e POSTGRES_PASSWORD=ch -e POSTGRES_DB=ch postgres:16-alpine
	wait_for docker exec "$name-postgres" pg_isready -h 127.0.0.1 -U ch
	settings=(-e CERT_HERDER_DB_DRIVER=postgres -e "CERT_HERDER_DATABASE_URL=postgres://ch:ch@postgres/ch?sslmode=disable")
fi
CERT_HERDER_API_KEY=ch_acceptance.$(openssl rand -hex 24)
# Development mode allows Vault without TLS.
start server -p 127.0.0.1::8080 -e CERT_HERDER_DEV_MODE=true -e CERT_HERDER_MASTER_KEY="$(docker run --rm "$image" generate-master-key)" \
	-e CERT_HERDER_API_BOOTSTRAP_JSON='[{"name":"acceptance","key":"'"$CERT_HERDER_API_KEY"'","expires_at":"2099-01-01T00:00:00Z"}]' \
	"${settings[@]}" "$image"
CERT_HERDER_URL=$(address server 8080)
export CERT_HERDER_URL CERT_HERDER_API_KEY
wait_for docker run --rm --network "$name" curlimages/curl:8.17.0 -sf http://server:8080/health

# --- Tests

TF_ACC=1
TF_ACC_TERRAFORM_PATH=$(readlink -f "${TF_ACC_TERRAFORM_PATH:-$(command -v terraform)}")
CHECKPOINT_DISABLE=1
export TF_ACC TF_ACC_TERRAFORM_PATH CHECKPOINT_DISABLE
test=(go test -count=1 -timeout 20m ./internal/provider -run "${ACC_RUN:-TestAcc}" "$@")
if command -v go >/dev/null; then
	"${test[@]}"
	exit
fi
library=$(realpath ../go-cert-herder)
caches=()
[[ -n "${GOCACHE:-}" ]] && caches+=(-v "$GOCACHE:/gocache" -e GOCACHE=/gocache)
[[ -n "${GOMODCACHE:-}" ]] && caches+=(-v "$GOMODCACHE:/gomod" -e GOMODCACHE=/gomod)
CERT_HERDER_URL=http://server:8080 VAULT_ADDR=http://vault:8200 \
	docker run --rm --init --network "$name" --name "$name-tests" -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false "${caches[@]}" \
	-e TF_ACC -e TF_ACC_TERRAFORM_PATH=/usr/local/bin/terraform -v "$TF_ACC_TERRAFORM_PATH:/usr/local/bin/terraform:ro" -e CHECKPOINT_DISABLE \
	-e CERT_HERDER_URL -e CERT_HERDER_API_KEY -e VAULT_ADDR -e VAULT_TOKEN -e ACC_VAULT_ROLE_ID -e ACC_VAULT_SECRET_ID \
	-v "$PWD:/src" -v "$library:/go-cert-herder:ro" -w /src golang:1.27 "${test[@]}"
