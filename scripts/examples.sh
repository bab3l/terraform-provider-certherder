#!/usr/bin/env bash
# Validates every example, and the code in the README and the guides, with the provider built from this tree.
# Needs Go and Terraform 1.11 or later. Downloads the other providers that the examples use.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
platform=$(go env GOOS)_$(go env GOARCH)
go build -o "$work/mirror/registry.terraform.io/bab3l/certherder/0.1.99/$platform/terraform-provider-certherder_v0.1.99" .
cat >"$work/cli.tfrc" <<EOF
provider_installation {
  filesystem_mirror {
    path    = "$work/mirror"
    include = ["bab3l/certherder"]
  }
  direct {
    exclude = ["bab3l/certherder"]
  }
}
EOF
mkdir "$work/cache"
export TF_CLI_CONFIG_FILE=$work/cli.tfrc TF_PLUGIN_CACHE_DIR=$work/cache TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=1 CHECKPOINT_DISABLE=1

failed=0
count=0
validate() { # name, file
	count=$((count + 1))
	local dir=$work/module-$count
	mkdir "$dir"
	cp "$2" "$dir/main.tf"
	grep -q required_providers "$2" || cat >"$dir/versions.tf" <<-'EOF'
		terraform {
		  required_providers {
		    certherder = { source = "bab3l/certherder" }
		  }
		}
	EOF
	if ! { terraform -chdir="$dir" init -backend=false -no-color && terraform -chdir="$dir" validate -no-color; } >"$dir/log" 2>&1; then
		echo "FAIL $1"
		cat "$dir/log"
		failed=1
	fi
}

while read -r file; do
	validate "$file" "$file"
done < <(find examples -name '*.tf' | sort)
for guide in README.md templates/guides/*.md; do
	awk '/^```terraform$/ {on = 1; next} /^```/ {on = 0} on' "$guide" >"$work/guide.tf"
	validate "$guide" "$work/guide.tf"
done
echo "$count examples, failed: $failed"
exit $failed
