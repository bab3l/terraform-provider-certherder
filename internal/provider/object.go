package provider

import (
	"context"
	"encoding/json"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"

	certherder "github.com/bab3l/go-cert-herder"
)

// object describes a kind of object for its resource and its data source. M is the resource's model, and O the
// server's type.
type object[M, O any] struct {
	name   string // without the provider's, such as dns_zone
	title  string // for messages, such as DNS zone
	schema func(context.Context) schema.Schema

	// create and update get the configuration too, which alone has write-only values. If they return an object
	// with an error, something was done, and the object is kept in the state. key is the Idempotency-Key for
	// create, which is called again with the same one if the answer got lost.
	create func(ctx context.Context, c *certherder.Client, key string, plan, config *M) (*O, error)
	update func(ctx context.Context, c *certherder.Client, plan, config, state *M, revision *int64) (*O, error)
	read   func(ctx context.Context, c *certherder.Client, m *M) (*O, error)
	remove func(ctx context.Context, c *certherder.Client, m *M) error
	// set copies what the server says to m, which has what was there before.
	set func(m *M, o *O)
	// revision is nil for objects without one.
	revision func(*O) int64
	// warnings, if set, are shown at each refresh.
	warnings func(*O) diag.Diagnostics
	// updated, if set, changes the state after an update that succeeded.
	updated func(plan, state *M)

	lookup lookup[O]
}

func idAttribute() schema.StringAttribute {
	return schema.StringAttribute{
		Computed: true, MarkdownDescription: "ID.",
		PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

func (o *object[M, O]) resource() resource.Resource { return &objectResource[M, O]{object: o} }

type objectResource[M, O any] struct {
	*object[M, O]
	client *certherder.Client
}

var (
	_ resource.ResourceWithConfigure   = (*objectResource[consumerModel, certherder.Consumer])(nil)
	_ resource.ResourceWithImportState = (*objectResource[consumerModel, certherder.Consumer])(nil)
)

func (r *objectResource[M, O]) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.name
}

func (r *objectResource[M, O]) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = r.schema(ctx)
}

func (r *objectResource[M, O]) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientOf(req.ProviderData, &resp.Diagnostics)
}

func (r *objectResource[M, O]) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config M
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	o, err := creating(ctx, func(ctx context.Context, key string) (*O, error) { return r.create(ctx, r.client, key, &plan, &config) })
	if o != nil {
		r.store(ctx, &plan, o, &resp.State, resp.Private, &resp.Diagnostics)
	}
	if err != nil {
		resp.Diagnostics.Append(r.notCreated(ctx, req, err))
	}
}

func (r *objectResource[M, O]) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state M
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	o, err := r.read(ctx, r.client, &state)
	switch {
	case isGone(err):
		resp.State.RemoveResource(ctx)
	case err != nil:
		resp.Diagnostics.Append(failure("read the "+r.title, err))
	default:
		r.store(ctx, &state, o, &resp.State, resp.Private, &resp.Diagnostics)
		if r.warnings != nil {
			resp.Diagnostics.Append(r.warnings(o)...)
		}
	}
}

func (r *objectResource[M, O]) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, config, state M
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	revision := storedRevision(ctx, req.Private, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	o, err := r.update(ctx, r.client, &plan, &config, &state, revision)
	if o != nil {
		m := plan
		r.set(&m, o)
		if r.updated != nil && err == nil {
			r.updated(&plan, &m)
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
		r.storeRevision(ctx, o, resp.Private, &resp.Diagnostics)
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, importedKey, nil)...)
	}
	if err != nil {
		resp.Diagnostics.Append(failure("update the "+r.title, err, secretsIn(req.Config.Raw)...))
	}
}

func (r *objectResource[M, O]) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state M
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	if err := r.remove(ctx, r.client, &state); err != nil && !isGone(err) {
		resp.Diagnostics.Append(failure("delete the "+r.title, err))
	}
}

// ImportState accepts an ID, or the name if the object has a unique one.
func (r *objectResource[M, O]) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !configured(r.client, &resp.Diagnostics) {
		return
	}
	q, err := r.lookup.parse(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	o, err := r.lookup.one(ctx, r.client, q)
	if err != nil {
		resp.Diagnostics.Append(failure("import the "+r.title, err))
		return
	}
	for _, attribute := range r.lookup.required {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(attribute), q[attribute])...)
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), r.lookup.id(o))...)
	resp.Diagnostics.Append(setPrivate(ctx, resp.Private, importedKey, true)...)
}

// store saves o in the state. m is what was planned or known before.
func (r *objectResource[M, O]) store(ctx context.Context, m *M, o *O, state *tfsdk.State, private privateState, diags *diag.Diagnostics) {
	r.set(m, o)
	diags.Append(state.Set(ctx, m)...)
	r.storeRevision(ctx, o, private, diags)
}

func (r *objectResource[M, O]) storeRevision(ctx context.Context, o *O, private privateState, diags *diag.Diagnostics) {
	if r.revision != nil {
		diags.Append(setPrivate(ctx, private, revisionKey, r.revision(o))...)
	}
}

// privateState is stored next to the state, but not shown to users.
type privateState interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
	SetKey(context.Context, string, []byte) diag.Diagnostics
}

// revisionKey has the object's revision as Terraform last saw it. An update sends it, so that the server
// refuses to overwrite a change that no plan has shown.
const revisionKey = "revision"

// importedKey is set from an import to the next update, while the state lacks what only the configuration has.
const importedKey = "imported"

func storedRevision(ctx context.Context, private privateState, diags *diag.Diagnostics) *int64 {
	return getPrivate[int64](ctx, private, revisionKey, diags)
}

func setPrivate(ctx context.Context, private privateState, key string, v any) diag.Diagnostics {
	b, err := json.Marshal(v)
	if err != nil {
		return diag.Diagnostics{diag.NewErrorDiagnostic("Cannot store private state", err.Error())}
	}
	return private.SetKey(ctx, key, b)
}

// getPrivate returns nil if there is no such key.
func getPrivate[T any](ctx context.Context, private privateState, key string, diags *diag.Diagnostics) *T {
	b, d := private.GetKey(ctx, key)
	diags.Append(d...)
	if len(b) == 0 {
		return nil
	}
	v := new(T)
	if err := json.Unmarshal(b, v); err != nil {
		diags.AddError("Cannot read private state", err.Error())
		return nil
	}
	return v
}

// sleep returns false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
