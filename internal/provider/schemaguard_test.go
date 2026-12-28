package provider

import (
	"context"
	"encoding/json"
	"flag"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// The schema guard compares the schemas with those of the last release, and refuses what would break
// configurations or states. After a release, or for a breaking change on purpose, update the file with
//
//	go test ./internal/provider -run TestSchemaGuard -update-schemas
const releasedSchemas = "testdata/schemas.json"

var updateSchemas = flag.Bool("update-schemas", false, "store the schemas as those of the last release")

// schemaAttribute is one attribute, or a whole resource if Type is "schema".
type schemaAttribute struct {
	Type      string `json:"type"`
	Required  bool   `json:"required,omitempty"`
	Optional  bool   `json:"optional,omitempty"`
	Computed  bool   `json:"computed,omitempty"`
	Sensitive bool   `json:"sensitive,omitempty"`
	WriteOnly bool   `json:"write_only,omitempty"`
}

func flatten(t *testing.T) map[string]schemaAttribute {
	t.Helper()
	server, err := factories["certherder"]()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.GetProviderSchema(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]schemaAttribute{}
	var add func(prefix string, attributes []*tfprotov6.SchemaAttribute)
	add = func(prefix string, attributes []*tfprotov6.SchemaAttribute) {
		for _, a := range attributes {
			s := schemaAttribute{Required: a.Required, Optional: a.Optional, Computed: a.Computed, Sensitive: a.Sensitive, WriteOnly: a.WriteOnly}
			if a.NestedType != nil {
				s.Type = "nested " + a.NestedType.Nesting.String()
				add(prefix+a.Name+".", a.NestedType.Attributes)
			} else {
				s.Type = a.Type.String()
			}
			out[prefix+a.Name] = s
		}
	}
	add("provider.", resp.Provider.Block.Attributes)
	for kind, schemas := range map[string]map[string]*tfprotov6.Schema{
		"resource": resp.ResourceSchemas, "data": resp.DataSourceSchemas, "ephemeral": resp.EphemeralResourceSchemas,
	} {
		for name, s := range schemas {
			out[kind+"."+name] = schemaAttribute{Type: "schema"}
			add(kind+"."+name+".", s.Block.Attributes)
			if len(s.Block.BlockTypes) > 0 {
				t.Errorf("%s has blocks, which the schema guard does not know", name)
			}
		}
	}
	return out
}

// breaks lists the changes from before to now that break users.
func breaks(before, now map[string]schemaAttribute) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(before)) {
		b, n := before[name], now[name]
		configurable := func(a schemaAttribute) bool { return a.Required || a.Optional }
		switch {
		case n.Type == "":
			out = append(out, name+" was removed")
		case n.Type != b.Type:
			out = append(out, name+" was "+b.Type+" and is "+n.Type)
		case n.Required && !b.Required:
			out = append(out, name+" is required now")
		case configurable(b) && !configurable(n):
			out = append(out, name+" cannot be set any more")
		case b.Computed && !n.Computed:
			out = append(out, name+" is not computed any more")
		case b.WriteOnly != n.WriteOnly:
			out = append(out, name+" changed whether it is write-only")
		case !b.Sensitive && n.Sensitive:
			out = append(out, name+" is sensitive now, which outputs must declare")
		case b.Sensitive && !n.Sensitive:
			out = append(out, name+" is not sensitive any more, and so Terraform shows it")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(now)) {
		if _, ok := before[name]; ok || !now[name].Required {
			continue
		}
		// A new attribute may be required only below something that is new too.
		if _, ok := before[name[:strings.LastIndex(name, ".")]]; ok || strings.HasPrefix(name, "provider.") {
			out = append(out, name+" is new and required")
		}
	}
	return out
}

func TestSchemaGuard(t *testing.T) {
	now := flatten(t)
	if *updateSchemas {
		b, err := json.MarshalIndent(now, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(releasedSchemas, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(releasedSchemas)
	if err != nil {
		t.Fatal(err)
	}
	var before map[string]schemaAttribute
	if err := json.Unmarshal(b, &before); err != nil {
		t.Fatal(err)
	}
	for _, s := range breaks(before, now) {
		t.Errorf("breaking change: %s", s)
	}
}

func TestSchemaGuardFinds(t *testing.T) {
	optional := schemaAttribute{Type: "String", Optional: true}
	before := map[string]schemaAttribute{"resource.x": {Type: "schema"}, "resource.x.a": optional}
	for name, test := range map[string]struct {
		change func(map[string]schemaAttribute)
		want   int
	}{
		"nothing": {func(map[string]schemaAttribute) {}, 0},
		"removed": {func(m map[string]schemaAttribute) { delete(m, "resource.x.a") }, 1},
		"other type": {func(m map[string]schemaAttribute) {
			m["resource.x.a"] = schemaAttribute{Type: "Number", Optional: true}
		}, 1},
		"required": {func(m map[string]schemaAttribute) {
			m["resource.x.a"] = schemaAttribute{Type: "String", Required: true}
		}, 1},
		"computed only": {func(m map[string]schemaAttribute) {
			m["resource.x.a"] = schemaAttribute{Type: "String", Computed: true}
		}, 1},
		"new optional": {func(m map[string]schemaAttribute) { m["resource.x.b"] = optional }, 0},
		"new required": {func(m map[string]schemaAttribute) {
			m["resource.x.b"] = schemaAttribute{Type: "String", Required: true}
		}, 1},
		"new with required": {func(m map[string]schemaAttribute) {
			m["resource.y"], m["resource.y.b"] = schemaAttribute{Type: "schema"}, schemaAttribute{Type: "String", Required: true}
		}, 0},
		"optional, computed": {func(m map[string]schemaAttribute) {
			m["resource.x.a"] = schemaAttribute{Type: "String", Optional: true, Computed: true}
		}, 0},
	} {
		now := maps.Clone(before)
		test.change(now)
		if got := breaks(before, now); len(got) != test.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
