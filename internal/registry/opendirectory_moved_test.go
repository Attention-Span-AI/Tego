// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// movingContext runs move the first time it is asked, after the folder to make a component in exists: the walk's
// check before each mkdir is the seam, so a folder is exchanged between two steps with no clock involved.
type movingContext struct {
	context.Context
	ready func() bool
	move  func()
	done  bool
}

func (c *movingContext) Err() error {
	if !c.done && c.ready() {
		c.done = true
		c.move()
	}
	return c.Context.Err()
}

// TestOpenDirectoryMakesNothingInAFolderMovedOutOfItsPath: a folder the walk holds that is moved away while the walk
// makes the components below it is no longer the folder at its path, so the call fails and the last folder it made
// is removed, never left beneath the moved folder with the call a success.
func TestOpenDirectoryMakesNothingInAFolderMovedOutOfItsPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(base, "held")
	if err := os.Mkdir(held, 0o700); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(held, "first")
	ctx := &movingContext{
		Context: context.Background(),
		ready:   func() bool { _, err := os.Stat(first); return err == nil },
		move:    func() { _ = os.Rename(held, held+".moved") },
	}
	d, err := OpenDirectoryContext(ctx, filepath.Join(first, "second"), true)
	if err == nil {
		_ = d.Close()
		t.Error("the call succeeded though its folder was moved while it was made")
	}
	if !ctx.done {
		t.Fatal("the folder was never moved: the test does not reach the seam")
	}
	if _, err := os.Stat(filepath.Join(held+".moved", "first", "second")); !os.IsNotExist(err) {
		t.Errorf("the last folder it made is still beneath the moved folder: %v", err)
	}
}

// TestOpenDirectoryOfAFolderThatExistsChecksItWasNotMoved: when the folders already exist, nothing is made and no
// mkdir check is reached; the walk's own check still fails a call whose held folder was moved away after the walk held
// it and before the check (the context's check between the two is the seam). create is set or not.
func TestOpenDirectoryOfAFolderThatExistsChecksItWasNotMoved(t *testing.T) {
	for _, create := range []bool{false, true} {
		t.Run(map[bool]string{false: "no create", true: "create"}[create], func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			held := filepath.Join(base, "held")
			dest := filepath.Join(held, "dest")
			if err := os.MkdirAll(dest, 0o700); err != nil {
				t.Fatal(err)
			}
			calls := 0
			ctx := &movingContext{
				Context: context.Background(),
				ready:   func() bool { calls++; return calls == 2 }, // the first check is the call's own, the second the walk's
				move:    func() { _ = os.Rename(held, held+".moved") },
			}
			d, err := OpenDirectoryContext(ctx, dest, create)
			if err == nil {
				_ = d.Close()
				t.Error("the call succeeded though the folder it held was moved before the check")
			}
			if !ctx.done {
				t.Fatal("the folder was never moved: the test does not reach the seam")
			}
		})
	}
}
