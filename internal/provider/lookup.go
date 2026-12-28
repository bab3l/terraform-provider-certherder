package provider

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	resourceschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	certherder "github.com/bab3l/go-cert-herder"
)

// lookup says how to find an object, for the data source and for import.
type lookup[O any] struct {
	// name is the attribute that finds an object besides id. It is empty if there is none.
	name string
	// required and optional are more attributes of the data source to search with.
	required, optional []string
	// hidden are attributes of the resource that the data source does not have.
	hidden []string
	// how completes "Reads the object ...", if it is not just by ID or name.
	how string
	// find returns the objects for the values of these attributes. q has only those that were given.
	find func(ctx context.Context, c *certherder.Client, q map[string]string) ([]O, error)
	id   func(*O) string
	// parseID, if set, replaces the usual reading of import IDs.
	parseID func(string) (map[string]string, error)
}

// one returns the only object for q.
func (l *lookup[O]) one(ctx context.Context, c *certherder.Client, q map[string]string) (*O, error) {
	found, err := l.find(ctx, c, q)
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("there is none with %s", describe(q))
	case 1:
		return &found[0], nil
	}
	return nil, fmt.Errorf("there are %d with %s, so use the id", len(found), describe(q))
}

func describe(q map[string]string) string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(q)) {
		parts = append(parts, fmt.Sprintf("%s %q", k, q[k]))
	}
	return strings.Join(parts, " and ")
}

// parse reads an import ID, which is an object's ID or name.
func (l *lookup[O]) parse(id string) (map[string]string, error) {
	switch {
	case l.parseID != nil:
		return l.parseID(id)
	case isUUID(id) || l.name == "":
		return map[string]string{"id": id}, nil
	}
	return map[string]string{l.name: id}, nil
}

func isUUID(s string) bool {
	return len(s) == 36 && strings.Count(s, "-") == 4 && !strings.ContainsFunc(s, func(r rune) bool {
		return !strings.ContainsRune("0123456789abcdefABCDEF-", r)
	})
}

// byID is find for objects that the server can get by ID and list by name.
func byID[O any](get func(context.Context, *certherder.Client, string) (*O, error),
	list func(context.Context, *certherder.Client, map[string]string) ([]O, error),
) func(context.Context, *certherder.Client, map[string]string) ([]O, error) {
	return func(ctx context.Context, c *certherder.Client, q map[string]string) ([]O, error) {
		id, ok := q["id"]
		if !ok {
			return list(ctx, c, q)
		}
		o, err := get(ctx, c, id)
		if err != nil {
			return nil, err
		}
		return []O{*o}, nil
	}
}

func (o *object[M, O]) dataSource() datasource.DataSource { return &objectDataSource[M, O]{object: o} }

// objectDataSource has the attributes of the resource, except those that only say what Terraform should do.
type objectDataSource[M, O any] struct {
	*object[M, O]
	client *certherder.Client
}

var (
	_ datasource.DataSourceWithConfigure        = (*objectDataSource[consumerModel, certherder.Consumer])(nil)
	_ datasource.DataSourceWithConfigValidators = (*objectDataSource[consumerModel, certherder.Consumer])(nil)
)

func (d *objectDataSource[M, O]) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + d.name
}

func (d *objectDataSource[M, O]) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientOf(req.ProviderData, &resp.Diagnostics)
}

func (d *objectDataSource[M, O]) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	attributes := readOnly(d.schema(ctx).Attributes, d.lookup.hidden, &resp.Diagnostics)
	how := cmp.Or(d.lookup.how, "with the given `id` or `"+d.lookup.name+"`")
	for _, name := range d.keys() {
		a, ok := attributes[name].(schema.StringAttribute)
		if !ok {
			resp.Diagnostics.AddError("Invalid schema", name+" is not text. This is a bug in the provider.")
			return
		}
		a.Required = slices.Contains(d.lookup.required, name)
		a.Optional = !a.Required
		a.Computed = !a.Required
		attributes[name] = a
	}
	resp.Schema = schema.Schema{MarkdownDescription: "Reads the " + d.title + " " + how + ".", Attributes: attributes}
}

// keys returns the attributes to search with.
func (d *objectDataSource[M, O]) keys() []string {
	keys := slices.Concat([]string{"id"}, d.lookup.required, d.lookup.optional)
	if d.lookup.name != "" {
		keys = append(keys, d.lookup.name)
	}
	return keys
}

func (d *objectDataSource[M, O]) ConfigValidators(context.Context) []datasource.ConfigValidator {
	if d.lookup.name == "" {
		return nil
	}
	return []datasource.ConfigValidator{datasourcevalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot(d.lookup.name))}
}

func (d *objectDataSource[M, O]) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !configured(d.client, &resp.Diagnostics) {
		return
	}
	q := map[string]string{}
	for _, name := range d.keys() {
		var v types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &v)...)
		if !v.IsNull() {
			q[name] = v.ValueString()
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	o, err := d.lookup.one(ctx, d.client, q)
	if err != nil {
		resp.Diagnostics.Append(failure("read the "+d.title, err))
		return
	}

	// Fill the resource's state, and take what the data source has too.
	s := d.schema(ctx)
	state := tfsdk.State{Schema: s, Raw: empty(s.Type().TerraformType(ctx))}
	for _, name := range d.lookup.required {
		resp.Diagnostics.Append(state.SetAttribute(ctx, path.Root(name), q[name])...)
	}
	var m M
	resp.Diagnostics.Append(state.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	d.set(&m, o)
	resp.Diagnostics.Append(state.Set(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	raw, err := project(state.Raw, resp.State.Schema.Type().TerraformType(ctx))
	if err != nil {
		resp.Diagnostics.AddError("Cannot convert the "+d.title, err.Error())
		return
	}
	resp.State.Raw = raw
}

// readOnly turns the attributes of a resource into those of its data source. Write-only ones and their
// versions are left out.
func readOnly(in map[string]resourceschema.Attribute, hidden []string, diags *diag.Diagnostics) map[string]schema.Attribute {
	out := map[string]schema.Attribute{}
	for name, a := range in {
		if a.IsWriteOnly() || strings.HasSuffix(name, "_wo_version") || slices.Contains(hidden, name) {
			continue
		}
		text := cmp.Or(a.GetMarkdownDescription(), a.GetDescription())
		switch a := a.(type) {
		case resourceschema.StringAttribute:
			out[name] = schema.StringAttribute{Computed: true, MarkdownDescription: text}
		case resourceschema.BoolAttribute:
			out[name] = schema.BoolAttribute{Computed: true, MarkdownDescription: text}
		case resourceschema.Int64Attribute:
			out[name] = schema.Int64Attribute{Computed: true, MarkdownDescription: text}
		case resourceschema.ListAttribute:
			out[name] = schema.ListAttribute{Computed: true, MarkdownDescription: text, ElementType: a.ElementType}
		case resourceschema.SetAttribute:
			out[name] = schema.SetAttribute{Computed: true, MarkdownDescription: text, ElementType: a.ElementType}
		case resourceschema.MapAttribute:
			out[name] = schema.MapAttribute{Computed: true, MarkdownDescription: text, ElementType: a.ElementType}
		case resourceschema.SingleNestedAttribute:
			out[name] = schema.SingleNestedAttribute{Computed: true, MarkdownDescription: text, Attributes: readOnly(a.Attributes, hidden, diags)}
		default:
			diags.AddError("Invalid schema", fmt.Sprintf("%s is a %T. This is a bug in the provider.", name, a))
		}
	}
	return out
}

// empty returns an object whose attributes are all null.
func empty(t tftypes.Type) tftypes.Value {
	attributes := map[string]tftypes.Value{}
	for name, at := range t.(tftypes.Object).AttributeTypes {
		attributes[name] = tftypes.NewValue(at, nil)
	}
	return tftypes.NewValue(t, attributes)
}

// project returns v with only those attributes that the object type t has.
func project(v tftypes.Value, t tftypes.Type) (tftypes.Value, error) {
	object, ok := t.(tftypes.Object)
	switch {
	case !ok:
		return v, nil
	case v.IsNull():
		return tftypes.NewValue(t, nil), nil
	}
	var from map[string]tftypes.Value
	if err := v.As(&from); err != nil {
		return v, err
	}
	to := map[string]tftypes.Value{}
	for name, at := range object.AttributeTypes {
		var err error
		if to[name], err = project(from[name], at); err != nil {
			return v, err
		}
	}
	return tftypes.NewValue(t, to), nil
}
