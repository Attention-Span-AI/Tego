// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func TestMeasureFixtureOutputGolden(t *testing.T) {
	dir := fixtureRun(t)
	// The warning names the place the price table was looked for, and the built-in place is not one place: a build
	// with test hooks names the home its caller's environment gives it, or none. The test names an absent table itself.
	own := t.TempDir()
	if err := os.Chmod(own, 0o700); err != nil { // the machine config's trust rule reads no file in a folder others can write
		t.Fatal(err)
	}
	prices := filepath.Join(own, "absent.yaml")
	machine, err := os.ReadFile(os.Getenv(config.EnvConfigVar))
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(own, "tego.yaml")
	if err := os.WriteFile(cfg, append(machine, []byte("prices: "+prices+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigVar, cfg)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"measure-fixture.golden", []string{"measure", dir}},
		{"measure-fixture-json.golden", []string{"measure", dir, "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := run(t, tc.args...)
			if code != identity.ExitOK {
				t.Fatalf("exit %d (stderr %q)", code, errs)
			}
			requireCommandGolden(t, tc.name, code, out, strings.ReplaceAll(errs, prices, "<prices>"))
		})
	}
}

func TestDriftFixtureOutputGolden(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "jq"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := runWithContract(t, driftContract)
	for _, name := range []string{"out", "config"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"drift-fixture.golden", []string{"drift", dir}},
		{"drift-fixture-json.golden", []string{"drift", dir, "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := run(t, tc.args...)
			if code != identity.ExitFinding {
				t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
			}
			requireCommandGolden(t, tc.name, code, out, errs)
		})
	}
}

func requireCommandGolden(t *testing.T, name string, code int, out, errs string) {
	t.Helper()
	// The package's temporary home changes across invocations; it is not command output content.
	if testHome != "" {
		out = strings.ReplaceAll(out, testHome, "<test-home>")
		errs = strings.ReplaceAll(errs, testHome, "<test-home>")
	}
	want := []byte(fmt.Sprintf("exit=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs))
	path := filepath.Join("testdata", name)
	if *updateGolden {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (go test -run 'Test(Measure|Drift)FixtureOutputGolden' ./internal/cli -update writes it)", err)
	}
	if string(got) != string(want) {
		t.Fatalf("output differs from %s:\ngot:\n%s\nwant:\n%s", path, want, got)
	}
}
