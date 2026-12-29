#!/usr/bin/env bash
# Collects the licences of everything that is linked into the provider in the folder licenses/, for the release
# archives. Fails if one is unknown or not in the list.
set -euo pipefail
cd "$(dirname "$0")/.."

allowed=MIT,BSD-2-Clause,BSD-3-Clause,ISC,Apache-2.0,MPL-2.0
work=$(mktemp -d)
trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT

GOBIN=$work go install github.com/google/go-licenses/v2@v2.0.1
export CGO_ENABLED=0
rm -rf licenses
mkdir -p licenses/go
# Each platform links some packages of its own.
# The provider's own licence is in the archives anyway.
for os in linux darwin windows freebsd; do
	GOOS=$os "$work/go-licenses" check . --ignore="$(go list -m)" --allowed_licenses="$allowed"
	GOOS=$os "$work/go-licenses" save . --ignore="$(go list -m)" --save_path="$work/$os"
	# It saves the whole source of MPL modules. The licence asks only to say where that is: see SOURCES.
	(cd "$work/$os" && find . -type f | grep -iE '/(licen[sc]e|copying|notice|copyright|patents)[^/]*$' | tar cf - -T -) | tar xf - -C licenses
	GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' .
done | awk 'NF == 2' | sort -u >"$work/modules"
cp "$(go env GOROOT)/LICENSE" licenses/go/LICENSE
{
	echo "The provider is linked with these modules. Their source is at the addresses, and their licences are in this folder."
	echo
	# In the addresses of the module proxy, "!a" stands for "A".
	awk 'function escaped(s,  out, i, c) {
		for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); out = out (c ~ /[A-Z]/ ? "!" tolower(c) : c) }
		return out
	}
	{print $1, $2, "https://proxy.golang.org/" escaped($1) "/@v/" escaped($2) ".zip"}' "$work/modules"
} >licenses/SOURCES

# Every module must have a licence here.
while read -r module _; do
	[[ -n "$(find "licenses/$module" -type f 2>/dev/null)" ]] || { echo "no licence for $module" >&2; exit 1; }
done <"$work/modules"
echo "$(wc -l <"$work/modules") modules, $(find licenses -type f | wc -l) files"
