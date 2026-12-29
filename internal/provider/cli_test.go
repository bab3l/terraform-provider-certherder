package provider

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	certherder "github.com/bab3l/go-cert-herder"
)

// workspace is a folder in which the real Terraform runs with the built provider.
type workspace struct {
	t   *testing.T
	dir string
	env []string

	running atomic.Pointer[os.Process]
}

// mirror builds the provider once and returns a folder from which Terraform can install it.
var mirror = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "certherder-mirror")
	if err != nil {
		return "", err
	}
	binary := filepath.Join(dir, "registry.terraform.io/bab3l/certherder/99.0.0", runtime.GOOS+"_"+runtime.GOARCH, "terraform-provider-certherder_v99.0.0")
	out, err := exec.Command("go", "build", "-o", binary, "../..").CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%w\n%s", err, out)
	}
	return dir, err
})

func TestMain(m *testing.M) {
	code := m.Run()
	if os.Getenv(resource.EnvTfAcc) != "" {
		if dir, err := mirror(); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
	os.Exit(code)
}

func newWorkspace(t *testing.T, config string, env ...string) *workspace {
	t.Helper()
	plugins, err := mirror()
	if err != nil {
		t.Fatal(err)
	}
	w := &workspace{t: t, dir: t.TempDir()}
	cliConfig := filepath.Join(w.dir, "cli.tfrc")
	w.write("cli.tfrc", `provider_installation {
  filesystem_mirror { path = "`+plugins+`" }
}`)
	w.write("main.tf", `terraform {
  required_providers {
    certherder = { source = "bab3l/certherder" }
  }
}
`+config)
	w.env = append(append(os.Environ(), "TF_CLI_CONFIG_FILE="+cliConfig, "TF_IN_AUTOMATION=1"), env...)
	w.must("init", "-no-color")
	t.Cleanup(func() {
		if out, err := w.run("destroy", "-auto-approve", "-no-color"); err != nil {
			t.Errorf("destroy: %s", out)
		}
	})
	return w
}

func (w *workspace) write(name, content string) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *workspace) run(args ...string) (string, error) {
	cmd := exec.CommandContext(context.Background(), os.Getenv("TF_ACC_TERRAFORM_PATH"), args...)
	cmd.Dir, cmd.Env = w.dir, w.env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	w.running.Store(cmd.Process)
	err := cmd.Wait()
	return out.String(), err
}

func (w *workspace) must(args ...string) string {
	w.t.Helper()
	out, err := w.run(args...)
	if err != nil {
		w.t.Fatalf("terraform %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// searchable returns the parts of a secret to look for. A PEM text can be stored with other line ends.
func searchable(secret string) []string {
	var out []string
	for line := range strings.Lines(secret) {
		if line = strings.TrimSpace(line); len(line) > 8 && !strings.HasPrefix(line, "-----") {
			out = append(out, line)
		}
	}
	return out
}

// No secret may be in any file that Terraform writes: the plan, the state and its backup, and the debug log.
func TestAccSecretsAreNotStored(t *testing.T) {
	c := accClient(t)
	own := newCA(t, "Secrets", testCA(t))
	secrets := map[string]string{
		"API key of the provider": os.Getenv("CERT_HERDER_API_KEY"),
		"HMAC key":                "c2VjcmV0cy10ZXN0LWhtYWMta2V5LTAwMDAx",
		"Vault token":             "secrets-test-vault-token-00001",
		"Vault secret ID":         "secrets-test-secret-id-00001",
		"PKI secret ID":           "secrets-test-pki-secret-id-00001",
		"PKI token":               "secrets-test-pki-token-00001",
		"API key":                 "secrets-test-" + strings.Repeat("k", 40),
		"CA key":                  own.keyPEM,
	}
	const config = `
variable "hmac" {
  ephemeral = true
}
variable "token" {
  ephemeral = true
}
variable "secret_id" {
  ephemeral = true
}
variable "pki_secret_id" {
  ephemeral = true
}
variable "pki_token" {
  ephemeral = true
}
variable "credential" {
  ephemeral = true
}
variable "ca_key" {
  ephemeral = true
}
variable "ca" {}
variable "generation" {
  type    = number
  default = 1
}

resource "certherder_issuer" "acme" {
  name = "secrets-acme"
  acme = {
    directory_url       = "https://acme.test/directory"
    eab_key_id          = "key"
    eab_hmac_wo         = var.hmac
    eab_hmac_wo_version = var.generation
  }
}
resource "certherder_issuer" "pki" {
  name = "secrets-pki"
  vault_pki = {
    address = "http://vault:8200"
    role    = "web"
    auth    = { method = "approle", role_id = "role", secret_id_wo = var.pki_secret_id, secret_id_wo_version = var.generation }
  }
}
resource "certherder_issuer" "pki_token" {
  name = "secrets-pki-token"
  vault_pki = {
    address = "http://vault:8200"
    role    = "web"
    auth    = { method = "token", token_wo = var.pki_token, token_wo_version = var.generation }
  }
}
resource "certherder_destination" "token" {
  name = "secrets-token"
  vault_kv = {
    address       = "http://vault:8200"
    mount         = "secret"
    path_template = "certs/{name}"
    auth          = { method = "token", token_wo = var.token, token_wo_version = var.generation }
  }
}
resource "certherder_destination" "approle" {
  name = "secrets-approle"
  vault_kv = {
    address       = "http://vault:8200"
    mount         = "secret"
    path_template = "certs/{name}"
    auth          = { method = "approle", role_id = "role", secret_id_wo = var.secret_id, secret_id_wo_version = var.generation }
  }
}
resource "certherder_credential" "test" {
  name              = "secrets"
  role              = "viewer"
  expires_at        = "2098-01-01T00:00:00Z"
  secret_wo         = var.credential
  secret_wo_version = var.generation
}
resource "certherder_issuer" "builtin" {
  name          = "secrets-builtin"
  builtin       = {}
  force_destroy = true
}
resource "certherder_authority" "test" {
  issuer_id                  = certherder_issuer.builtin.id
  method                     = "import"
  signed_certificate_pem     = var.ca
  private_key_pem_wo         = var.ca_key
  private_key_pem_wo_version = 1
  activate                   = true
  force_destroy              = true
}
resource "certherder_certificate" "test" {
  name      = "secrets"
  issuer_id = certherder_authority.test.issuer_id
  domains   = ["secrets.test"]
}
ephemeral "certherder_certificate_private_key" "test" {
  certificate_id = certherder_certificate.test.id
}
data "certherder_issuer" "test" {
  id = certherder_issuer.acme.id
}
data "certherder_destination" "test" {
  id = certherder_destination.token.id
}
data "certherder_certificate" "test" {
  id = certherder_certificate.test.id
}
# The key has to reach the provider for this test to mean something.
resource "terraform_data" "test" {
  input = ephemeralasnull(ephemeral.certherder_certificate_private_key.test.private_key_pem) == null
}
`
	w := newWorkspace(t, config,
		"TF_VAR_hmac="+secrets["HMAC key"], "TF_VAR_token="+secrets["Vault token"], "TF_VAR_secret_id="+secrets["Vault secret ID"],
		"TF_VAR_pki_secret_id="+secrets["PKI secret ID"], "TF_VAR_pki_token="+secrets["PKI token"], "TF_VAR_credential="+secrets["API key"],
		"TF_VAR_ca_key="+secrets["CA key"], "TF_VAR_ca="+own.chainPEM)
	w.env = append(w.env, "TF_LOG=TRACE", "TF_LOG_PATH="+filepath.Join(w.dir, "trace.log"))

	outputs := w.must("plan", "-out=create.tfplan", "-no-color") + w.must("apply", "-no-color", "create.tfplan")
	found, err := certherder.ListAll(c.CertificatesAPI.ListCertificates(t.Context()).Name("secrets"))
	if err != nil || len(found) != 1 {
		t.Fatalf("%d certificates: %v", len(found), err)
	}
	if secrets["certificate's key"], _, err = c.CertificatesAPI.GetCertificatePrivateKey(t.Context(), found[0].Id, "current").Execute(); err != nil {
		t.Fatal(err)
	}
	w.env = append(w.env, "TF_VAR_generation=2")
	outputs += w.must("plan", "-out=change.tfplan", "-no-color") + w.must("apply", "-no-color", "change.tfplan")
	outputs += w.must("plan", "-destroy", "-out=destroy.tfplan", "-no-color") + w.must("show", "-json", "change.tfplan") + w.must("show", "-json")

	texts := map[string][]byte{"the output": []byte(outputs)}
	err = filepath.WalkDir(w.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name := filepath.Base(path)
		texts[name] = content
		if strings.HasSuffix(name, ".tfplan") {
			return unzip(name, content, texts)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Private state is base64 in the plan, and in the state base64 of that.
	for name, content := range maps.Clone(texts) {
		for _, layer := range []string{" in base64", " in base64 twice"} {
			var decoded []byte
			for _, match := range base64Text.FindAll(content, -1) {
				if b, err := base64.StdEncoding.DecodeString(string(match)); err == nil {
					decoded = append(decoded, b...)
				}
			}
			texts[name+layer], content = decoded, decoded
		}
	}
	for _, name := range []string{"terraform.tfstate", "terraform.tfstate in base64", "terraform.tfstate.backup", "trace.log", "create.tfplan/tfplan", "change.tfplan/tfstate", "destroy.tfplan/tfplan"} {
		if len(texts[name]) == 0 {
			t.Errorf("%s was not searched", name)
		}
	}
	// The search works: it finds something that is not secret.
	if !bytes.Contains(texts["terraform.tfstate"], []byte("secrets-builtin")) || !bytes.Contains(texts["create.tfplan/tfplan"], []byte("secrets-builtin")) {
		t.Error("the search does not find ordinary values")
	}
	for what, secret := range secrets {
		parts := searchable(secret)
		if len(parts) == 0 {
			t.Errorf("%s: nothing to search for", what)
		}
		for name, content := range texts {
			for _, part := range parts {
				if bytes.Contains(content, []byte(part)) {
					t.Errorf("%s has the %s", name, what)
				}
			}
		}
	}
}

var base64Text = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)

func unzip(name string, content []byte, into map[string][]byte) error {
	z, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return err
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return err
		}
		if into[name+"/"+f.Name], err = io.ReadAll(r); err != nil {
			return err
		}
	}
	return nil
}

// A failed first order is a warning. The certificate stays, untainted, and the next apply orders again.
func TestAccFailedCreation(t *testing.T) {
	c := accClient(t)
	w := newWorkspace(t, `
resource "certherder_issuer" "test" {
  name          = "failed-creation"
  builtin       = {}
  force_destroy = true
}
resource "certherder_certificate" "test" {
  name      = "failed-creation"
  issuer_id = certherder_issuer.test.id
  domains   = ["failed-creation.test"]
}
`)
	if out := w.must("apply", "-auto-approve", "-no-color"); !strings.Contains(out, "Warning: The certificate was created, but its CA did not issue it") || !strings.Contains(out, "postcondition") {
		t.Fatalf("no warning:\n%s", out)
	}
	id := w.id(certAddress)
	if id == "" {
		t.Fatal("the certificate is not in the state")
	}
	if out := w.must("plan", "-no-color"); !strings.Contains(out, "0 to add, 1 to change, 0 to destroy") {
		t.Errorf("the order is still owed, but the plan is:\n%s", out)
	}
	if out, err := w.run("apply", "-auto-approve", "-no-color"); err == nil || !strings.Contains(out, "Error: Cannot get the certificate from its CA") {
		t.Errorf("the second failure: %v\n%s", err, out)
	}
	w.write("ca.tf", `
resource "certherder_authority" "test" {
  issuer_id     = certherder_issuer.test.id
  method        = "generate"
  common_name   = "Failed Creation"
  activate      = true
  force_destroy = true
}`)
	w.must("apply", "-auto-approve", "-no-color", "-target=certherder_authority.test")
	w.must("apply", "-auto-approve", "-no-color")
	if got := w.id(certAddress); got != id {
		t.Errorf("the certificate has the ID %s and had %s", got, id)
	}
	o, err := getCertificate(t.Context(), c, id)
	if err != nil || o.LatestVersion == nil {
		t.Errorf("no version: %v", err)
	}
	w.unchanged()
}

// With a postcondition, as in the documentation, a failed first order fails the apply, and still taints nothing.
func TestAccFailedCreationWithPostcondition(t *testing.T) {
	accClient(t)
	w := newWorkspace(t, `
resource "certherder_issuer" "test" {
  name          = "failed-postcondition"
  builtin       = {}
  force_destroy = true
}
resource "certherder_certificate" "test" {
  name      = "failed-postcondition"
  issuer_id = certherder_issuer.test.id
  domains   = ["failed-postcondition.test"]
  lifecycle {
    postcondition {
      condition     = self.version_id != null
      error_message = "The certificate was not issued."
    }
  }
}
`)
	if out, err := w.run("apply", "-auto-approve", "-no-color"); err == nil || !strings.Contains(out, "The certificate was not issued.") {
		t.Errorf("%v\n%s", err, out)
	}
	if state := w.must("show", "-no-color"); !strings.Contains(state, "failed-postcondition.test") || strings.Contains(state, "tainted") {
		t.Errorf("the state is:\n%s", state)
	}
}

// Without waiting, a failure shows up later: the plan orders again.
func TestAccFailedOrderWithoutWaiting(t *testing.T) {
	accClient(t)
	w := newWorkspace(t, `
resource "certherder_issuer" "test" {
  name          = "failed-no-wait"
  builtin       = {}
  force_destroy = true
}
resource "certherder_certificate" "test" {
  name           = "failed-no-wait"
  issuer_id      = certherder_issuer.test.id
  domains        = ["failed-no-wait.test"]
  wait_for_issue = false
}
`)
	w.must("apply", "-auto-approve", "-no-color")
	for range 60 {
		if strings.Contains(w.must("plan", "-no-color"), "1 to change") {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Error("the failed order is forgotten")
}

// Waiting that ends too early taints nothing, orders nothing twice, and goes on with the next apply.
func TestAccInterruptedWait(t *testing.T) {
	accClient(t)
	for name, interrupt := range map[string]bool{"timeout": false, "ctrl-c": true} {
		t.Run(name, func(t *testing.T) {
			p := newProxy(t)
			config := withCA("interrupted-"+name) + certificate("interrupted-"+name, `"interrupted.test"`, `timeouts = { create = "`+map[bool]string{false: "2s", true: "10m"}[interrupt]+`" }`)
			w := newWorkspace(t, config, "CERT_HERDER_URL="+p.URL)
			t.Cleanup(func() { p.set(nil) })
			var once sync.Once
			running := func(rw http.ResponseWriter, r *http.Request, forward http.Handler) bool {
				if !strings.HasPrefix(r.URL.Path, "/api/v1/jobs/") {
					return false
				}
				if interrupt {
					once.Do(w.interrupt)
				}
				answerAs(rw, r, forward, func(v map[string]any) { v["state"] = "running"; delete(v, "finished_at") })
				return true
			}
			p.set(running)
			out, err := w.run("apply", "-auto-approve", "-no-color")
			if (err != nil) != interrupt || !strings.Contains(out, "The certificate is not there yet") {
				t.Fatalf("%v\n%s", err, out)
			}
			id := w.id(certAddress)
			if out := w.must("plan", "-no-color"); id == "" || !strings.Contains(out, "0 to add, 1 to change, 0 to destroy") {
				t.Fatalf("the ID is %q, and the plan:\n%s", id, out)
			}
			p.set(nil)
			w.must("apply", "-auto-approve", "-no-color")
			if got := w.id(certAddress); got != id {
				t.Errorf("the certificate was replaced")
			}
			if n := p.count("POST /api/v1/certificates/" + id + "/issue"); n != 1 {
				t.Errorf("%d orders", n)
			}
			w.unchanged()
		})
	}
}

// Ctrl-C while the server creates something: the object is in the state all the same.
func TestAccInterruptedCreation(t *testing.T) {
	c := accClient(t)
	p := newProxy(t)
	w := newWorkspace(t, `
resource "certherder_credential" "test" {
  name              = "interrupted"
  role              = "admin"
  expires_at        = "2098-01-01T00:00:00Z"
  secret_wo         = "`+strings.Repeat("i", 43)+`"
  secret_wo_version = 1
}
`, "CERT_HERDER_URL="+p.URL)
	p.set(func(rw http.ResponseWriter, r *http.Request, forward http.Handler) bool {
		if r.Method != http.MethodPost {
			return false
		}
		w.interrupt()
		time.Sleep(time.Second) // for Terraform to pass it on to the provider
		if r.Context().Err() != nil {
			t.Error("the request was given up")
		}
		forward.ServeHTTP(rw, r)
		return true
	})
	out, _ := w.run("apply", "-auto-approve", "-no-color")
	if !strings.Contains(out, "Interrupt received") {
		t.Fatalf("not interrupted:\n%s", out)
	}
	p.set(nil)
	found, err := certherder.ListAll(c.CredentialsAPI.ListCredentials(t.Context()).Name("interrupted"))
	if err != nil || len(found) != 1 || w.id("certherder_credential.test") != found[0].Id {
		t.Errorf("%d keys, and the state has %q: %v", len(found), w.id("certherder_credential.test"), err)
	}
	w.unchanged()
}

// A proxy that has lost the server answers 404 for everything. Terraform must not forget its objects.
func TestAccProxyNotFound(t *testing.T) {
	accClient(t)
	p := newProxy(t)
	w := newWorkspace(t, `
resource "certherder_consumer" "test" {
  name          = "proxy-404"
  name_patterns = ["proxy-404.test"]
}
`, "CERT_HERDER_URL="+p.URL)
	w.must("apply", "-auto-approve", "-no-color")
	id := w.id("certherder_consumer.test")
	p.set(func(rw http.ResponseWriter, r *http.Request, forward http.Handler) bool {
		return strings.HasPrefix(r.URL.Path, "/api/v1/consumers/") && notHere(rw, r, forward)
	})
	if out, err := w.run("plan", "-no-color"); err == nil || strings.Contains(out, "to add") {
		t.Errorf("plan: %v\n%s", err, out)
	}
	if out, err := w.run("destroy", "-auto-approve", "-refresh=false", "-no-color"); err == nil {
		t.Errorf("destroy:\n%s", out)
	}
	p.set(nil)
	if got := w.id("certherder_consumer.test"); got != id {
		t.Errorf("the state has %q, not %q", got, id)
	}
	w.unchanged()
}

// A signing CA that someone revokes is not overlooked.
func TestAccRevokedAuthority(t *testing.T) {
	c := accClient(t)
	w := newWorkspace(t, withCA("revoked-ca"))
	w.must("apply", "-auto-approve", "-no-color")
	if out := w.must("plan", "-no-color"); strings.Contains(out, "revoked") {
		t.Errorf("a warning too early:\n%s", out)
	}
	_, _, err := c.BuiltInCAAPI.RevokeAuthority(t.Context(), w.id("certherder_issuer.test"), w.id("certherder_authority.test")).
		RevocationInput(certherder.RevocationInput{Reason: certherder.REVOCATIONREASON_KEY_COMPROMISE}).Execute()
	if err != nil {
		t.Fatal(err)
	}
	if out := w.must("plan", "-no-color"); !strings.Contains(out, "Warning: A CA was revoked") || !strings.Contains(out, "No changes") {
		t.Errorf("the plan is:\n%s", out)
	}
	w.must("apply", "-auto-approve", "-no-color", "-refresh-only")
	if out := w.must("show", "-no-color"); !regexp.MustCompile(`revoked_at +=`).MatchString(out) {
		t.Errorf("no revoked_at:\n%s", out)
	}
}

// interrupt is Ctrl-C for the Terraform that runs.
func (w *workspace) interrupt() {
	if err := w.running.Load().Signal(os.Interrupt); err != nil {
		w.t.Error(err)
	}
}

func (w *workspace) unchanged() {
	w.t.Helper()
	if out := w.must("plan", "-no-color"); !strings.Contains(out, "No changes") {
		w.t.Errorf("the plan is:\n%s", out)
	}
}

// id returns the ID of a resource in the state.
func (w *workspace) id(address string) string {
	w.t.Helper()
	var state struct {
		Values struct {
			RootModule struct {
				Resources []struct {
					Address string
					Values  struct{ ID string }
				}
			} `json:"root_module"`
		}
	}
	if err := json.Unmarshal([]byte(w.must("show", "-json")), &state); err != nil {
		w.t.Fatal(err)
	}
	for _, r := range state.Values.RootModule.Resources {
		if r.Address == address {
			return r.Values.ID
		}
	}
	return ""
}
