// Package provider is the Terraform provider for cert-herder.
package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

// The series of cert-herder that this provider is tested with, as major and minor version. Older servers
// lack what it needs. Newer ones get a warning.
const (
	supportedMajor = 0
	supportedMinor = 4
	// oldestServer has the API that this provider needs.
	oldestServer = "0.3.0"
)

const (
	defaultTimeout = 60 // seconds
	defaultRetries = 3
)

type certHerderProvider struct {
	version string
}

// New returns a function that makes the provider.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &certHerderProvider{version: version} }
}

type providerModel struct {
	URL            types.String `tfsdk:"url"`
	APIKey         types.String `tfsdk:"api_key"`
	Insecure       types.Bool   `tfsdk:"insecure"`
	CAPEM          types.String `tfsdk:"ca_pem"`
	RequestTimeout types.Int64  `tfsdk:"request_timeout"`
	MaxRetries     types.Int64  `tfsdk:"max_retries"`
}

func (p *certHerderProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "certherder"
	resp.Version = p.version
}

func (p *certHerderProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages [cert-herder](https://github.com/bab3l/cert-herder), which issues, renews and delivers TLS certificates.",
		Attributes: map[string]schema.Attribute{
			"url": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Address of the server, such as `https://certs.example.com`. Required here or as `CERT_HERDER_URL`.",
			},
			"api_key": schema.StringAttribute{
				Optional: true, Sensitive: true,
				MarkdownDescription: "API key. Most resources need one with the role `admin`. It belongs to one tenant: with a key of another tenant, all objects look as if someone " +
					"had deleted them, and Terraform plans to create them again. Required here or as `CERT_HERDER_API_KEY`.",
			},
			"insecure": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Do not check the server's certificate. Whoever is between Terraform and the server can then read the API key, " +
					"so prefer `ca_pem`. Environment variable: `CERT_HERDER_INSECURE`. Default: `false`.",
			},
			"ca_pem": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "PEM certificates of CAs to trust for the server, in addition to the system's. " +
					"Environment variable: `CERT_HERDER_CA_PEM`.",
			},
			"request_timeout": schema.Int64Attribute{
				Optional: true, Validators: []validator.Int64{int64validator.AtLeast(1)},
				MarkdownDescription: fmt.Sprintf("Seconds that a request may take, including its retries. "+
					"Environment variable: `CERT_HERDER_REQUEST_TIMEOUT`. Default: `%d`.", defaultTimeout),
			},
			"max_retries": schema.Int64Attribute{
				Optional: true, Validators: []validator.Int64{int64validator.AtLeast(0)},
				MarkdownDescription: fmt.Sprintf("How often a request is sent again after a connection error or a temporary failure. "+
					"Only requests that are safe to repeat are. Environment variable: `CERT_HERDER_MAX_RETRIES`. Default: `%d`.", defaultRetries),
			},
		},
	}
}

func (p *certHerderProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, v := range []interface{ IsUnknown() bool }{m.URL, m.APIKey, m.Insecure, m.CAPEM, m.RequestTimeout, m.MaxRetries} {
		if v.IsUnknown() {
			// It depends on something that is not created yet. New objects can still be planned, and clientOf
			// explains what cannot.
			return
		}
	}
	m.fromEnvironment(&resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	client, err := m.client(p.version)
	if err != nil {
		resp.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}
	checkServer(ctx, client, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.ResourceData, resp.DataSourceData, resp.EphemeralResourceData = client, client, client
}

// fromEnvironment fills in what the configuration leaves out.
func (m *providerModel) fromEnvironment(diags *diag.Diagnostics) {
	env := func(name string, missing bool, set func(string) error) {
		v := os.Getenv(name)
		if !missing || v == "" {
			return
		}
		if set(v) != nil {
			diags.AddError("Invalid environment variable", name+" has an invalid value.")
		}
	}
	text := func(dst *types.String) func(string) error {
		return func(s string) error { *dst = types.StringValue(s); return nil }
	}
	number := func(dst *types.Int64, least int64) func(string) error {
		return func(s string) error {
			n, err := strconv.ParseInt(s, 10, 32)
			if err == nil && n < least {
				err = strconv.ErrRange
			}
			*dst = types.Int64Value(n)
			return err
		}
	}
	env("CERT_HERDER_URL", m.URL.IsNull(), text(&m.URL))
	env("CERT_HERDER_API_KEY", m.APIKey.IsNull(), text(&m.APIKey))
	env("CERT_HERDER_CA_PEM", m.CAPEM.IsNull(), text(&m.CAPEM))
	env("CERT_HERDER_INSECURE", m.Insecure.IsNull(), func(s string) error {
		b, err := strconv.ParseBool(s)
		m.Insecure = types.BoolValue(b)
		return err
	})
	env("CERT_HERDER_REQUEST_TIMEOUT", m.RequestTimeout.IsNull(), number(&m.RequestTimeout, 1))
	env("CERT_HERDER_MAX_RETRIES", m.MaxRetries.IsNull(), number(&m.MaxRetries, 0))
	if m.RequestTimeout.IsNull() {
		m.RequestTimeout = types.Int64Value(defaultTimeout)
	}
	if m.MaxRetries.IsNull() {
		m.MaxRetries = types.Int64Value(defaultRetries)
	}
	if m.URL.ValueString() == "" {
		diags.AddAttributeError(path.Root("url"), "Missing server address", "Set url in the provider block, or the environment variable CERT_HERDER_URL.")
	}
	if m.APIKey.ValueString() == "" {
		diags.AddAttributeError(path.Root("api_key"), "Missing API key", "Set api_key in the provider block, or the environment variable CERT_HERDER_API_KEY.")
	}
}

func (m *providerModel) client(version string) (*certherder.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: m.Insecure.ValueBool()} // #nosec G402 -- only if asked for
	if pem := m.CAPEM.ValueString(); pem != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(pem)) {
			return nil, errors.New("ca_pem has no PEM certificate")
		}
		tlsConfig.RootCAs = roots
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return certherder.New(m.URL.ValueString(), m.APIKey.ValueString(),
		certherder.WithHTTPClient(&http.Client{Transport: transport, Timeout: time.Duration(m.RequestTimeout.ValueInt64()) * time.Second}),
		certherder.WithRetries(int(m.MaxRetries.ValueInt64())),
		certherder.WithUserAgent("terraform-provider-certherder/"+version))
}

// checkServer refuses servers that lack what the provider needs, and warns about ones it was not tested with.
func checkServer(ctx context.Context, client *certherder.Client, diags *diag.Diagnostics) {
	v, err := client.CheckServer(ctx)
	switch {
	case errors.Is(err, certherder.ErrUnsupportedServer) && certherder.StatusCode(err) == http.StatusNotFound:
		diags.AddError("Unsupported cert-herder server", fmt.Sprintf("The server does not tell its version, so it is older than %s, which this provider needs. "+
			"Upgrade the server. If it is newer, check the url: it must be the address of cert-herder itself, without /api.", oldestServer))
		return
	case errors.Is(err, certherder.ErrUnsupportedServer):
		diags.AddError("Unsupported cert-herder server", err.Error())
		return
	case certherder.StatusCode(err) == http.StatusUnauthorized:
		diags.AddError("The server does not accept the API key", "It may be mistyped, expired or revoked.")
		return
	case err != nil:
		diags.AddError("Cannot reach the cert-herder server", err.Error())
		return
	}
	if newerSeries(v.Version) {
		diags.AddWarning("Untested cert-herder server", fmt.Sprintf("The server has version %s, and this provider was tested with %d.%d. "+
			"Look for a newer version of the provider.", v.Version, supportedMajor, supportedMinor))
	}
}

// newerSeries reports whether a version such as 0.4.1 is of a later series than the supported one. Builds
// that are not releases, such as "dev", are not.
func newerSeries(version string) bool {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) != 3 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major > supportedMajor || major == supportedMajor && minor > supportedMinor
}

// clientOf returns the client that Configure made, from the data that Terraform passes on. It is nil if there
// is none yet.
func clientOf(data any, diags *diag.Diagnostics) *certherder.Client {
	if data == nil {
		return nil
	}
	client, ok := data.(*certherder.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("Got %T. This is a bug in the provider.", data))
	}
	return client
}

// configured reports whether there is a client, or else an error.
func configured(client *certherder.Client, diags *diag.Diagnostics) bool {
	if client == nil {
		diags.AddError("The provider is not configured yet", "Its configuration depends on values that are only known after apply. "+
			"Create what it depends on first, for example with -target.")
	}
	return client != nil
}

func (p *certHerderProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		consumers.resource, profiles.resource, issuers.resource, dnsZones.resource, destinations.resource,
		credentials.resource, newAuthorityResource, newCertificateResource,
	}
}

func (p *certHerderProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		consumers.dataSource, profiles.dataSource, issuers.dataSource, dnsZones.dataSource, destinations.dataSource,
		credentials.dataSource, authorities.dataSource, certificates.dataSource,
		newTrustBundleDataSource, newVersionDataSource,
	}
}

func (p *certHerderProvider) EphemeralResources(context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{newPrivateKeyEphemeral}
}
