// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import "testing"

// -path: leaves out a file or folder, each one given (0088 PW-6).
func TestQueryLeavesOutPaths(t *testing.T) {
	x, _ := codexShaped(t)
	x.add(410, `"kind":"fs","source":"seccomp","rule":"unmatched","verdict":"observed","op":"open","flags":0,"path":"/etc/hosts"`)
	s := &Snapshot{Runs: []*Run{x.write(t)}}
	count := func(q string) int {
		t.Helper()
		f, _, err := ParseQuery(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s.Query(f).Matched
	}
	all, etc, hosts := count(""), count("path:/etc"), count("path:/etc/hosts")
	if etc <= hosts || hosts == 0 {
		t.Fatalf("path:/etc holds %d lines and path:/etc/hosts %d", etc, hosts)
	}
	for q, want := range map[string]int{
		"-path:/etc":                             all - etc,
		"-path:/etc/hosts":                       all - hosts,
		"path:/etc -path:/etc/hosts":             etc - hosts,
		"-path:/etc/hosts -path:/etc/os-release": all - hosts - count("path:/etc/os-release"),
		"-path:~/nothing-of-this-name kind:fs":   count("kind:fs"),
	} {
		if n := count(q); n != want {
			t.Errorf("%s: %d lines, want %d", q, n, want)
		}
	}
}

// prog: finds the refused starts of a program beside the lines of its running (0088 PW-6): a refused curl ran in its
// caller. The Program facet counts what prog: matches.
func TestQueryProgramHoldsItsRefusedStarts(t *testing.T) {
	x, _ := codexShaped(t)
	x.exec(700, 11, "200/6", true, "curl", "https://example.org")
	r := x.write(t)
	s := &Snapshot{Runs: []*Run{r}}
	count := func(q string) int {
		t.Helper()
		f, _, err := ParseQuery(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s.Query(f).Matched
	}
	all := count("")
	for q, want := range map[string]int{
		"prog:curl":        3, // its exec, its connection and the refused start
		"-prog:curl":       all - 3,
		"prog:lsb_release": 1, // only ever refused
	} {
		if n := count(q); n != want {
			t.Errorf("%s: %d lines, want %d", q, n, want)
		}
	}
	for _, v := range s.Query(Filter{Facets: true}).Facets.Program.Values {
		if n := count("prog:" + v.Value); n != v.Count {
			t.Errorf("Program facet %s: %d, but prog:%s matches %d", v.Value, v.Count, v.Value, n)
		}
	}
}
