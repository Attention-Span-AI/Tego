// SPDX-License-Identifier: AGPL-3.0-only

package liveblock

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A block on the programs of a folder written through a link refuses the programs of the folder the link leads to,
// which is what the supervisor sees a started program's own path as.
func TestExecFolderBlockThroughALink(t *testing.T) {
	ctx := context.Background()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"data/tools", "opt"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "data", "tools"), filepath.Join(root, "opt", "link")); err != nil {
		t.Fatal(err)
	}
	value, real := root+"/opt/link/", root+"/data/tools/"
	// add puts the block of value in the run's overlay, as a writer's first step does.
	add := func(t *testing.T, dir string, kind Kind, value string) Entry {
		t.Helper()
		var held Entry
		if _, err := Update(ctx, dir, testRun, func(o *Overlay) (bool, error) {
			_, ok, err := o.Add(kind, value, "uid:1 pid:2 cli", t0)
			held, _ = o.Find(kind, value)
			return ok, err
		}); err != nil {
			t.Fatal(err)
		}
		return held
	}
	// run is a run directory whose launcher made the named marks.
	run := func(marks ...string) string {
		dir := t.TempDir()
		for _, m := range marks {
			if err := os.WriteFile(filepath.Join(dir, m), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	dir := run("live-real", "live-exec-real")
	got, err := AddReal(ctx, dir, testRun, KindExec, value, add(t, dir, KindExec, value))
	if err != nil || got != (RealOutcome{Real: real}) {
		t.Fatalf("AddReal = %+v, %v; want the real folder %s", got, err, real)
	}
	o, err := Read(dir, testRun)
	if err != nil || len(o.Blocks) != 1 || o.Blocks[0].Real != real {
		t.Fatalf("overlay %+v, %v", o, err)
	}
	s := Compile(o, Resolved{})
	for _, name := range []string{value + "curl", real + "curl", real + "sub/curl"} {
		if e, ok := s.MatchExec([]string{name}, FileID{}, false, nil); !ok || e.Rule() != "live.block[exec:"+value+"]" {
			t.Errorf("%s runs past the block: %q %v", name, e.Rule(), ok)
		}
	}
	for _, name := range []string{root + "/data/curl", root + "/data/tools-2/curl"} {
		if _, ok := s.MatchExec([]string{name}, FileID{}, false, nil); ok {
			t.Errorf("%s is refused, outside both folders", name)
		}
	}
	// Adding it again keeps the real folder.
	if got, err := AddReal(ctx, dir, testRun, KindExec, value, add(t, dir, KindExec, value)); err != nil || got.Real != real {
		t.Errorf("a second add = %+v, %v", got, err)
	}

	// A launcher that reads a path block's real path and not a program folder's gets the value alone, and the writer
	// names the folder left uncovered.
	old := run("live-real")
	got, err = AddReal(ctx, old, testRun, KindExec, value, add(t, old, KindExec, value))
	if err != nil || got != (RealOutcome{Uncovered: real}) {
		t.Errorf("an older launcher: AddReal = %+v, %v; want %s uncovered", got, err, real)
	}
	if o, err := Read(old, testRun); err != nil || o.V != Version || o.Blocks[0].Real != "" {
		t.Errorf("an older launcher's overlay: %+v, %v", o, err)
	}

	// A folder that is its own real path, a program named by its path and one by name alone resolve to nothing.
	for _, v := range []string{real, root + "/opt/link/curl", "curl"} {
		dir := run("live-real", "live-exec-real")
		if got, err := AddReal(ctx, dir, testRun, KindExec, v, add(t, dir, KindExec, v)); err != nil || got != (RealOutcome{}) {
			t.Errorf("%s: AddReal = %+v, %v; want nothing", v, got, err)
		}
	}
}
