// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"testing"
)

// TestDeferMissingPrograms: a program not on the run's PATH is an error unless DeferMissingPrograms is passed, and
// Offline alone never defers it, so tego run --offline still refuses.
func TestDeferMissingPrograms(t *testing.T) {
	for _, c := range []struct {
		name    string
		opts    []CompileOption
		wantErr bool
	}{
		{"none", nil, true},
		{"offline", []CompileOption{Offline()}, true},
		{"defer", []CompileOption{DeferMissingPrograms()}, false},
		{"offline and defer", []CompileOption{Offline(), DeferMissingPrograms()}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			contract := f.load("version: 0\nname: t\ncommand: [nosuchprogram]\nexec:\n  allow: [nosuchprogram, \"kubectl get\"]\n")
			_, ds, err := Compile(contract, f.machine, f.opts(c.opts...)...)
			if (err != nil) != c.wantErr {
				t.Fatalf("err %v, want an error: %v\n%s", err, c.wantErr, render(ds))
			}
			want := SeverityWarning
			if c.wantErr {
				want = SeverityError
			}
			if !hasFinding(ds, CodeExecNotOnPath, want) {
				t.Errorf("want %s as %s:\n%s", CodeExecNotOnPath, want, render(ds))
			}
		})
	}
}

// TestDeferMissingProgramsTheSREExample: the example rules for Claude Code on a Kubernetes lab can be imported before
// either Claude Code or kubectl is installed: deferred, they compile with no error at all.
func TestDeferMissingProgramsTheSREExample(t *testing.T) {
	body, err := os.ReadFile("../../../examples/agents/sre-agent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	contract := f.load(string(body))
	_, ds, err := Compile(contract, f.machine, f.opts(Offline(), DeferMissingPrograms())...)
	if err != nil {
		t.Fatalf("the example does not compile with its programs missing: %v\n%s", err, render(ds))
	}
	if !hasFinding(ds, CodeExecNotOnPath, SeverityWarning) {
		t.Errorf("the missing programs are not named:\n%s", render(ds))
	}
}
