// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"context"
	"strings"
	"testing"
)

// TestTheRunPagesReadARunStartWithAndWithoutExecBound (record revision 43, ADR 0174 D20): the dashboard's run, its line page
// and its receipt read a run_start that lists the files the run's store-folder names were bound to as they read one of
// revision 42 that does not; the line page labels the member and keeps the stored line whole.
func TestTheRunPagesReadARunStartWithAndWithoutExecBound(t *testing.T) {
	for name, tc := range map[string]struct {
		run, members string
		listed       bool
	}{
		"a new record":  {"r-3f9c2a1b-0dmeggtrb9ncn-bound1", `"record_minor":43,"exec_path":["/nix/store/aaa-jq/bin"],"exec_path_from":"inherited","exec_bound":[{"name":"jq","file":"/nix/store/aaa-jq/bin/jq"}],"exec_bound_omitted":2,"exec_bound_elsewhere":[{"name":"git","class":"yours"}],"exec_bound_elsewhere_omitted":1`, true},
		"an old record": {"r-3f9c2a1b-0dmeggtrb9ncn-bound2", `"record_minor":42`, false},
	} {
		t.Run(name, func(t *testing.T) {
			x := newXRun(t, tc.run)
			seq := x.add(100, `"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,`+tc.members)
			x.exec(200, 6, "100/5", false, "jq", "--version")
			r := x.write(t)
			lv, err := Explain(x.root, r, seq)
			if err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(lv.Raw, `"exec_bound":[{"name":"jq","file":"/nix/store/aaa-jq/bin/jq"}]`); has != tc.listed {
				t.Errorf("the stored line holds exec_bound = %v: %s", has, lv.Raw)
			}
			found := false
			for _, f := range lv.Fields {
				if f.Unknown {
					t.Errorf("field %q has no label", f.Key)
				}
				found = found || strings.HasPrefix(f.Key, "exec_bound")
			}
			if found != tc.listed {
				t.Errorf("the line page lists exec_bound = %v", found)
			}
			if _, err := LoadReceipt(context.Background(), x.root, tc.run); err != nil {
				t.Errorf("receipt: %v", err)
			}
			snap, err := Load(x.root)
			if err != nil || len(snap.Runs) != 1 {
				t.Fatalf("snapshot: %v", err)
			}
		})
	}
}
