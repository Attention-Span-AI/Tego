// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// recordedDenyWriteKeys are the keys every deny_write row of run_start's baseline replay facts carries,
// recordedDenyWriteOmitted those a row carries only when set, and recordedDenyWriteStripped the FSRule fields
// recordedRows leaves out: the record's shape (ADR 0177 changes none of it). Every FSRule field is in one of the three.
var (
	recordedDenyWriteKeys = []string{"Path", "Kind", "Access", "Raw", "Pos", "Resolved", "Mount", "Filesystem", "Device",
		"IsMountPoint", "Overlay", "Btrfs", "Missing", "Unenforced", "BuiltIn", "AskRead", "Regular", "Nlink", "FileMountPoint",
		"DirCaseExact", "Runtime", "RuntimeDev", "RuntimeIno"}
	recordedDenyWriteOmitted  = []string{"BuiltinRule", "Fence", "StdDevice", "AliasOf", "ProjectTemp"}
	recordedDenyWriteStripped = []string{"Names", "Through"}
)

// TestTheRecordShapeNamesEveryFSRuleField: each JSON name of FSRule is in exactly one of the record's three lists, an
// always-present key without omitempty and a key present when set with it, so a field added to FSRule fails here until
// someone decides whether run_start carries it; and a row with every field set, through recordedRows, marshals to
// exactly the recorded keys.
func TestTheRecordShapeNamesEveryFSRuleField(t *testing.T) {
	typ := reflect.TypeFor[FSRule]()
	var row FSRule
	v := reflect.ValueOf(&row).Elem()
	seen := map[string]bool{}
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" {
			name = f.Name
		}
		seen[name] = true
		omit := slices.Contains(strings.Split(opts, ","), "omitempty")
		switch {
		case slices.Contains(recordedDenyWriteKeys, name):
			if omit {
				t.Errorf("FSRule.%s is omitempty, so a row does not always carry %q", f.Name, name)
			}
		case slices.Contains(recordedDenyWriteOmitted, name):
			if !omit {
				t.Errorf("FSRule.%s is not omitempty, so every row carries %q", f.Name, name)
			}
		case slices.Contains(recordedDenyWriteStripped, name):
		default:
			t.Errorf("FSRule.%s (%q) is in none of the record's lists: say whether run_start's replay facts carry it", f.Name, name)
		}
		nonZero(t, v.Field(i))
	}
	for _, name := range slices.Concat(recordedDenyWriteKeys, recordedDenyWriteOmitted, recordedDenyWriteStripped) {
		if !seen[name] {
			t.Errorf("the record's lists name %q, which FSRule has not", name)
		}
	}
	data, err := json.Marshal(recordedRows([]FSRule{row}))
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(data, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("%v: %s", err, data)
	}
	got := slices.Sorted(maps.Keys(rows[0]))
	want := slices.Sorted(slices.Values(slices.Concat(recordedDenyWriteKeys, recordedDenyWriteOmitted)))
	if !slices.Equal(got, want) {
		t.Errorf("a row with every field set is recorded with the keys\n%v\nwant\n%v", got, want)
	}
}

// nonZero sets v, each exported field of a struct and the one element of a slice, to a value other than its zero.
func nonZero(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		nonZero(t, s.Index(0))
		v.Set(s)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				nonZero(t, v.Field(i))
			}
		}
	default:
		t.Fatalf("no value other than zero for a %s field", v.Type())
	}
}

// TestBaselineReplayFactsLeaveHeldNamesOut: run_start's baseline replay facts are what they were before the built-in
// deny_write set held names (ADR 0177): the rows carry no FSRule.Names or FSRule.Through, the replay of a run whose
// table holds names reproduces every coverage cell from them, and a record whose facts did carry the names (one
// written by a build that put them there) replays to the same cells, since neither membership nor coverage reads them.
func TestBaselineReplayFactsLeaveHeldNamesOut(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	layDotfilesHome(t, f)
	// Not ~/.config: the baseline's user layer has the registry there. dots2 holds the link on ~/.profile's way and the
	// place ~/.zshenv leads to; out/ is a repository with its harness places not there. The baseline's deny_write of
	// dots2/real/profile is where ~/.profile lands, beside its held link dots2/sub, so a cell that read the names would
	// differ between the two replays. Its deny_write of dots2/sub/other is spelled through that link, so its row records
	// it (FSRule.Through). Tier cgroup, where a decision plane can hold a baseline entry inside a write grant.
	if err := os.WriteFile(filepath.Join(f.home, "dots2", "real", "other"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := f.load(fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: cgroup\nfs:\n  write: [%q, \"./out/\"]\n",
		filepath.Join(f.home, "dots2")))
	m := baselineMachine(t, f, "  fs: {deny_write: ['"+filepath.Join(f.home, "dots", "git", "config")+"', '"+
		filepath.Join(f.home, "dots2", "real", "profile")+"', '"+filepath.Join(f.home, "dots2", "sub", "other")+"'], deny_read: ['"+
		filepath.Join(f.home, "dots", "systemd")+"']}\n")
	rt, ds, err := Compile(c, m, f.opts()...)
	if err != nil {
		t.Fatalf("%v %v", err, ds)
	}
	if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return len(r.Names) > 0 }) {
		t.Fatal("the table holds no names; the test needs a run that does")
	}
	if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return len(r.Through) > 0 }) {
		t.Fatal("no row records the links its spelling passes through; the test needs one that does")
	}
	for _, plane := range []struct {
		tier  backend.Tier
		plane string
	}{{backend.TierCgroup, "lsm"}, {backend.TierCgroup, "fmod_ret"}, {backend.TierBPFLSM, "lsm"}} {
		p := record.RunStartPayload{Tier: string(plane.tier), DecisionPlane: plane.plane}
		if err := rt.RecordBaseline(&p, m, plane.tier, plane.plane, false, true); err != nil {
			t.Fatal(err)
		}
		var raw struct {
			DenyWrite []map[string]json.RawMessage `json:"deny_write"`
		}
		if err := json.Unmarshal(p.Baseline.Replay, &raw); err != nil {
			t.Fatal(err)
		}
		// The record's shape: a deny_write row of the facts holds the keys it held before the set held names, and no other,
		// so a field compile adds to FSRule (Names, or the next one) does not enter run_start unnoticed.
		for _, r := range raw.DenyWrite {
			for k := range r {
				if !slices.Contains(recordedDenyWriteKeys, k) && !slices.Contains(recordedDenyWriteOmitted, k) {
					t.Errorf("%s: a deny_write row of the replay facts carries %q, not in the record's shape: %s", plane.tier, k, r["Path"])
				}
			}
			for _, k := range recordedDenyWriteKeys {
				if _, ok := r[k]; !ok {
					t.Errorf("%s: a deny_write row of the replay facts lacks %q: %s", plane.tier, k, r["Path"])
				}
			}
		}
		var facts baselineRecordFacts
		if err := json.Unmarshal(p.Baseline.Replay, &facts); err != nil {
			t.Fatal(err)
		}
		if len(facts.DenyWrite) != len(rt.DenyWrite) {
			t.Fatalf("%s: the facts have %d deny_write rows, the table %d", plane.tier, len(facts.DenyWrite), len(rt.DenyWrite))
		}
		if _, err := ReplayRecordedBaseline(c, p); err != nil {
			t.Errorf("%s: the replay without the names: %v", plane.tier, err)
		}
		// The facts as a build that recorded the names wrote them: the same cells.
		for i := range facts.DenyWrite {
			facts.DenyWrite[i].Names = rt.DenyWrite[i].Names
		}
		before := p.Baseline.Replay
		if p.Baseline.Replay, err = json.Marshal(facts); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(before, p.Baseline.Replay) {
			t.Fatal("the names did not go back into the facts")
		}
		if err := p.Baseline.SealEvidence(); err != nil {
			t.Fatal(err)
		}
		if _, err := ReplayRecordedBaseline(c, p); err != nil {
			t.Errorf("%s: the replay with the names: %v", plane.tier, err)
		}
	}
}
