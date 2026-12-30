package provider

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	certherder "github.com/bab3l/go-cert-herder"
)

const testKey = "ch_test.secret-of-the-test"

// versionServer is a cert-herder that only tells its version.
func versionServer(t *testing.T, version, api string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != testKey {
			t.Error("the request has no API key")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":"`+version+`","api_version":"`+api+`"}`)
	}
}

// configure runs the provider's Configure with these settings, and the environment as it is.
func configure(t *testing.T, settings map[string]any) (*certherder.Client, diag.Diagnostics) {
	t.Helper()
	ctx := t.Context()
	p := New("test")()
	var s provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &s)
	object := s.Schema.Type().TerraformType(ctx).(tftypes.Object)
	values := map[string]tftypes.Value{}
	for name, at := range object.AttributeTypes {
		values[name] = tftypes.NewValue(at, settings[name])
	}
	var resp provider.ConfigureResponse
	p.Configure(ctx, provider.ConfigureRequest{Config: tfsdk.Config{Schema: s.Schema, Raw: tftypes.NewValue(object, values)}}, &resp)
	client, _ := resp.ResourceData.(*certherder.Client)
	return client, resp.Diagnostics
}

func clearEnvironment(t *testing.T) {
	for _, name := range []string{"URL", "API_KEY", "INSECURE", "CA_PEM", "REQUEST_TIMEOUT", "MAX_RETRIES"} {
		t.Setenv("CERT_HERDER_"+name, "")
	}
}

func messages(diags diag.Diagnostics) string {
	var out []string
	for _, d := range diags {
		out = append(out, d.Severity().String()+": "+d.Summary()+": "+d.Detail())
	}
	return strings.Join(out, "\n")
}

func TestServerVersions(t *testing.T) {
	clearEnvironment(t)
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		want    string // part of the message, or "" for none
	}{
		{"supported", versionServer(t, "0.4.1", "1.0"), ""},
		{"older series", versionServer(t, "0.3.0", "1.0"), ""},
		{"development", versionServer(t, "dev", "1.0"), ""},
		{"newer series", versionServer(t, "0.5.0", "1.1"), "Warning: Untested cert-herder server: The server has version 0.5.0"},
		{"other API", versionServer(t, "1.0.0", "2.0"), "Error: Unsupported cert-herder server"},
		{"older than 0.3.0", http.NotFound, "Error: Unsupported cert-herder server: The server does not tell its version, so it is older than 0.3.0"},
		{"wrong key", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }, "Error: The server does not accept the API key"},
		{"broken", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, "Error: Cannot reach the cert-herder server"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := httptest.NewServer(test.handler)
			defer s.Close()
			client, diags := configure(t, map[string]any{"url": s.URL, "api_key": testKey})
			got := messages(diags)
			if !strings.Contains(got, test.want) || (test.want == "") != (got == "") {
				t.Errorf("got %q, want %q", got, test.want)
			}
			if (client == nil) != diags.HasError() {
				t.Error("there must be a client exactly if there is no error")
			}
			if strings.Contains(got, "secret-of-the-test") {
				t.Error("the message has the API key")
			}
		})
	}
}

func TestEnvironment(t *testing.T) {
	s := httptest.NewTLSServer(versionServer(t, "0.3.0", "1.0"))
	defer s.Close()
	s.Config.ErrorLog = nil
	clearEnvironment(t)
	if _, diags := configure(t, nil); !strings.Contains(messages(diags), "CERT_HERDER_URL") || !strings.Contains(messages(diags), "CERT_HERDER_API_KEY") {
		t.Errorf("missing settings: %s", messages(diags))
	}
	t.Setenv("CERT_HERDER_URL", s.URL)
	t.Setenv("CERT_HERDER_API_KEY", testKey)
	t.Setenv("CERT_HERDER_MAX_RETRIES", "0")
	if _, diags := configure(t, nil); !strings.Contains(messages(diags), "certificate") {
		t.Errorf("the server's certificate is not known, but: %s", messages(diags))
	}
	if _, diags := configure(t, map[string]any{"insecure": true}); diags.HasError() {
		t.Errorf("insecure: %s", messages(diags))
	}
	t.Setenv("CERT_HERDER_INSECURE", "true")
	if _, diags := configure(t, nil); diags.HasError() {
		t.Errorf("CERT_HERDER_INSECURE: %s", messages(diags))
	}
	if _, diags := configure(t, map[string]any{"insecure": false}); !diags.HasError() {
		t.Error("the configuration must win over the environment")
	}
	t.Setenv("CERT_HERDER_INSECURE", "")
	t.Setenv("CERT_HERDER_CA_PEM", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})))
	if _, diags := configure(t, nil); diags.HasError() {
		t.Errorf("CERT_HERDER_CA_PEM: %s", messages(diags))
	}
	for name, value := range map[string]string{"CA_PEM": "nonsense", "MAX_RETRIES": "-1", "REQUEST_TIMEOUT": "0", "INSECURE": "maybe"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CERT_HERDER_"+name, value)
			if _, diags := configure(t, nil); !diags.HasError() {
				t.Errorf("%s=%s is accepted", name, value)
			}
		})
	}
}

// A configuration that depends on a resource not created yet must not stop the plan.
func TestUnknownConfiguration(t *testing.T) {
	clearEnvironment(t)
	client, diags := configure(t, map[string]any{"url": tftypes.UnknownValue, "api_key": testKey})
	if client != nil || len(diags) > 0 {
		t.Errorf("client %v, %s", client != nil, messages(diags))
	}
	if configured(nil, &diags) || !diags.HasError() {
		t.Error("requests without a client must fail with an explanation")
	}
}

func TestSchemas(t *testing.T) {
	server, err := factories["certherder"]()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.GetProviderSchema(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range resp.Diagnostics {
		t.Errorf("%s: %s", d.Summary, d.Detail)
	}
	if r, d, e := len(resp.ResourceSchemas), len(resp.DataSourceSchemas), len(resp.EphemeralResourceSchemas); r != 8 || d != 10 || e != 1 {
		t.Errorf("got %d resources, %d data sources and %d ephemeral resources", r, d, e)
	}
}
