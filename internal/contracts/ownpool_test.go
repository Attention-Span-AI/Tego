// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// A process on a pool of its own gets a slot at once while other holders have every slot of the pool it left.
func TestOwnHelperPoolLeavesTheSharedPool(t *testing.T) {
	prev, prevRoot := helperReservationPool, keptSlotRoot
	var roots []string // the kept slots' folders the calls below make
	t.Cleanup(func() {
		helperReservationPool, keptSlotRoot = prev, prevRoot
		for _, root := range roots {
			_ = os.RemoveAll(root)
		}
	})
	shared := fmt.Sprintf("tego.contracts-test.shared.%d.%d", os.Getpid(), time.Now().UnixNano())
	helperReservationPool = shared
	for _, slot := range helperSlots(false) {
		name := fmt.Sprintf("@%s.%d.%d", shared, os.Geteuid(), slot)
		holder, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = holder.Close() })
	}
	OwnHelperPool()
	roots = append(roots, keptSlotRoot)
	if helperReservationPool == shared || helperReservationPool == "tego.contracts-check" {
		t.Fatalf("the pool is still a shared one: %s", helperReservationPool)
	}
	ctx := testutil.Context(t)
	reservation, lease, err := reserveHelper(ctx, uint32(os.Geteuid()), false)
	if err != nil {
		t.Fatalf("a process on a pool of its own was kept out by the holders of the shared one: %v", err)
	}
	closeReservation(reservation)
	closePipe(lease)
	first := helperReservationPool
	OwnHelperPool()
	roots = append(roots, keptSlotRoot)
	if helperReservationPool == first {
		t.Errorf("two calls gave one name, %s: two processes that start in the same instant must not share it", first)
	}
}

// A test file that runs the helper command for its test binary also takes that binary off the user's pool, in the
// same file: a test binary on the user's pool takes slots from the person's dashboard and from every other test
// binary on the machine, and fails when they hold them all.
func TestEveryHelperDispatchTakesItsOwnPool(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the module root is not two folders up: %v", err)
	}
	dispatches := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "archive" || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Each in two parts, so that this file is not one of them.
		if !strings.Contains(string(text), "HelperMain(os.Args"+"[2:])") {
			return nil
		}
		dispatches++
		if !strings.Contains(string(text), "OwnHelperPool"+"()\n") {
			rel, _ := filepath.Rel(root, path)
			t.Errorf("%s runs the helper command for its test binary and does not call OwnHelperPool: its tests' helpers are on the user's pool", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if dispatches == 0 {
		t.Fatal("no test file runs the helper command: this test reads nothing")
	}
}
