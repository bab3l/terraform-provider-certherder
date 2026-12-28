package provider

import (
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestSecretUpdate(t *testing.T) {
	null, one, two, secret := types.Int64Null(), types.Int64Value(1), types.Int64Value(2), types.StringValue("s")
	for _, test := range []struct {
		name            string
		value           types.String
		version, before types.Int64
		dropped         bool
		want            string // unset, null or s
	}{
		{"new", secret, one, null, false, "s"},
		{"unchanged", secret, one, one, false, "unset"},
		{"new version", secret, two, one, false, "s"},
		{"dropped by the server", secret, one, one, true, "s"},
		{"removed", types.StringNull(), null, one, false, "null"},
		{"never there", types.StringNull(), null, null, true, "unset"},
	} {
		got := secretUpdate(test.value, test.version, test.before, test.dropped)
		s := "unset"
		if got.IsSet() {
			if s = "null"; got.Get() != nil {
				s = *got.Get()
			}
		}
		if s != test.want {
			t.Errorf("%s: got %s, want %s", test.name, s, test.want)
		}
	}
}

func TestSameTime(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	written := types.StringValue("2027-01-01T08:00:00+08:00")
	if got := sameTime(written, &at); !got.Equal(written) {
		t.Errorf("the same time is written as %s", got)
	}
	later := at.Add(time.Second)
	if got := sameTime(written, &later); got.ValueString() != "2027-01-01T00:00:01Z" {
		t.Errorf("another time is %s", got)
	}
	if !sameTime(written, nil).IsNull() {
		t.Error("no time must be null")
	}
}

func TestParseImportID(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	if q, err := consumers.lookup.parse(id); err != nil || q["id"] != id {
		t.Errorf("ID: %v, %v", q, err)
	}
	if q, err := consumers.lookup.parse("web"); err != nil || q["name"] != "web" {
		t.Errorf("name: %v, %v", q, err)
	}
	if q, err := authorities.lookup.parse(id + "/" + id); err != nil || q["issuer_id"] != id || q["id"] != id {
		t.Errorf("CA: %v, %v", q, err)
	}
	for _, bad := range []string{id, "", id + "/web", "web/" + id} {
		if _, err := authorities.lookup.parse(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}
