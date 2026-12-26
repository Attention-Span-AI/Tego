// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// TestEnvFilterFieldsValidate (ADR 0067 D5): run_start's env_filter is one of three words; env_dropped stands only under
// env_filter credentials, sorted, once, at most MaxEnvDropped names of the record's name pattern; env_dropped_more is
// not negative; none of the three keys is written when it is empty.
func TestEnvFilterFieldsValidate(t *testing.T) {
	for _, p := range []RunStartPayload{
		{RecordMinor: Minor},
		{RecordMinor: Minor, EnvFilter: EnvFilterPass},
		{RecordMinor: Minor, EnvFilter: EnvFilterWhole},
		{RecordMinor: Minor, EnvFilter: EnvFilterCredentials, EnvDropped: []string{"GITHUB_TOKEN", "UPLOAD"}, EnvDroppedMore: 2},
		{RecordMinor: MinorEveryLaunch, EnvFilter: EnvFilterCredentials, EnvDropped: []string{"GH_TOKEN"}},
	} {
		if err := p.ValidateFields(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	if b, _ := json.Marshal(RunStartPayload{}); strings.Contains(string(b), "env_") {
		t.Errorf("an empty run_start writes an env key: %s", b)
	}
	many := make([]string, MaxEnvDropped+1)
	for i := range many {
		many[i] = "A" + strconv.Itoa(1000+i) + "_TOKEN"
	}
	for name, p := range map[string]RunStartPayload{
		"unknown filter":         {EnvFilter: "all"},
		"names under pass":       {EnvFilter: EnvFilterPass, EnvDropped: []string{"GH_TOKEN"}},
		"count under whole":      {EnvFilter: EnvFilterWhole, EnvDroppedMore: 1},
		"names with no filter":   {EnvDropped: []string{"GH_TOKEN"}},
		"not a name":             {EnvFilter: EnvFilterCredentials, EnvDropped: []string{"a-b_TOKEN"}},
		"a value in a name":      {EnvFilter: EnvFilterCredentials, EnvDropped: []string{"GH_TOKEN=x"}},
		"unsorted":               {EnvFilter: EnvFilterCredentials, EnvDropped: []string{"NPM_TOKEN", "GH_TOKEN"}},
		"twice":                  {EnvFilter: EnvFilterCredentials, EnvDropped: []string{"GH_TOKEN", "GH_TOKEN"}},
		"too many":               {EnvFilter: EnvFilterCredentials, EnvDropped: many},
		"a negative count":       {EnvFilter: EnvFilterCredentials, EnvDroppedMore: -1},
		"an empty name in names": {EnvFilter: EnvFilterCredentials, EnvDropped: []string{""}},
	} {
		p.RecordMinor = Minor
		if err := p.ValidateFields(); err == nil || !strings.Contains(err.Error(), "env-filter") {
			t.Errorf("%s: err = %v, want env-filter", name, err)
		}
	}
}

// TestEnvFilterKeysSpeltOtherwise (docs/VERSIONING.md §2): a run_start key spelt like an env_* member but in another
// case is refused field-case at revision 43, where the members are read exactly, and below 43 it is an unknown member
// a reader ignores, as no ledger written then had the fields.
func TestEnvFilterKeysSpeltOtherwise(t *testing.T) {
	for _, member := range []string{`"Env_Filter":"whole"`, `"ENV_DROPPED":["GH_TOKEN"]`, `"env_Dropped_More":1`} {
		for minor, want := range map[int]string{MinorAskResolverPath: "field-case", MinorAskResolverPath - 1: ""} {
			err := base(KindRunStart, fmt.Sprintf(`{"record_minor":%d,%s}`, minor, member)).ValidateAt(minor)
			if got := FieldCode(err); got != want || want == "" && err != nil {
				t.Errorf("%s at %d: %v (code %q), want %q", member, minor, err, got, want)
			}
		}
	}
}
