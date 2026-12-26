// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"strings"
	"testing"
)

// TestTheLinePageShowsTheStoredLineAndASummaryWithoutThePath: a run_start's exec_path (record revision 43) names the person's
// other projects and tools. The line page's Raw and Pretty are the stored line, byte for byte, which holds it; its Fields, the
// page's summary of the line, hold the number of directories and none of them; every other member stays.
func TestTheLinePageShowsTheStoredLineAndASummaryWithoutThePath(t *testing.T) {
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-path01")
	seq := x.add(100, `"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"record_minor":43,"exec_path":["/home/u/work/client-x/bin","","/usr/bin"],"exec_path_from":"inherited","resolvers":["192.0.2.53:53"]`)
	r := x.write(t)
	lv, err := Explain(x.root, r, seq)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"raw": lv.Raw, "pretty": lv.Pretty} {
		if !strings.Contains(text, "client-x") || !strings.Contains(text, `"exec_path"`) || strings.Contains(text, "not shown") {
			t.Errorf("%s is not the stored line: %s", name, text)
		}
	}
	if !strings.HasPrefix(lv.Raw, `{"v":1,`) || !strings.Contains(lv.Raw, `"resolvers":["192.0.2.53:53"]`) {
		t.Errorf("raw: %s", lv.Raw)
	}
	var keys []string
	for _, f := range lv.Fields {
		keys = append(keys, f.Key)
		if strings.Contains(f.Raw, "client-x") || strings.Contains(f.Value, "client-x") {
			t.Errorf("field %q shows the PATH: %q %q", f.Key, f.Value, f.Raw)
		}
		if f.Unknown {
			t.Errorf("field %q has no label", f.Key)
		}
	}
	if !strings.Contains(strings.Join(keys, " "), "exec_path_shown") || strings.Contains(strings.Join(keys, " "), " exec_path ") {
		t.Errorf("fields %v", keys)
	}
	// A line with no exec_path is returned as it was, and so is anything that is no object.
	for _, in := range []string{`{"a":1}`, `[1]`, ``, `{"exec_path`} {
		if got := string(withoutExecPath([]byte(in))); got != in {
			t.Errorf("%q came back as %q", in, got)
		}
	}
	if got := string(withoutExecPath([]byte(`{"a":1,"exec_path":["/x","]"],"b":2}`))); got != `{"a":1,"exec_path_shown":"2 directories, not shown: a PATH names other projects and tools","b":2}` {
		t.Errorf("a member in the middle: %s", got)
	}
}
