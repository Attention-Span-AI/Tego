// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestStatusSaysHowMuchRoomTheRunsTake: above 5 GiB tego status ends with one line that says the size and the command
// that removes old runs. The runs are counted once an hour, and again as soon as one was removed.
func TestStatusSaysHowMuchRoomTheRunsTake(t *testing.T) {
	root := gcRoot(t)
	old, id := endedRun(t, root, time.Now().Add(-time.Hour)), endedRun(t, root, time.Now())
	blobs := filepath.Join(root, old, ledger.BlobsDir)
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(blobs, "big")
	size := func(n int64) {
		t.Helper()
		f, err := os.Create(big)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := f.Truncate(n); err != nil { // a hole: no disk is used
			t.Fatal(err)
		}
	}
	status := func(args ...string) string {
		t.Helper()
		code, out, errs := run(t, append([]string{"status"}, args...)...)
		if code != identity.ExitOK {
			t.Fatalf("exit %d (stdout %q stderr %q)", code, out, errs)
		}
		return out
	}
	const says = "Your runs take 6.0 GiB on disk. To remove the old ones: tego gc. To keep only the last 7 days: tego gc --keep 7d\n"
	countAgain := func() {
		t.Helper()
		if err := os.Remove(filepath.Join(root, runsRoomFile)); err != nil {
			t.Fatal(err)
		}
	}

	size(4 << 30)
	if out := status(); strings.Contains(out, "Your runs take") {
		t.Errorf("a line below 5 GiB:\n%s", out)
	}
	size(6 << 30)
	if out := status(); strings.Contains(out, "Your runs take") {
		t.Errorf("the runs were counted twice within the hour:\n%s", out)
	}
	countAgain()
	for _, args := range [][]string{nil, {"--all"}, {id}} {
		if out := status(args...); !strings.HasSuffix(out, says) || strings.Count(out, "Your runs take") != 1 {
			t.Errorf("status %q does not end with the line:\n%s", args, out)
		}
	}
	if out := status("--json"); strings.Contains(out, "Your runs take") {
		t.Errorf("--json holds the line:\n%s", out)
	}
	if err := os.Rename(filepath.Join(root, old), filepath.Join(t.TempDir(), old)); err != nil {
		t.Fatal(err)
	}
	if out := status(); strings.Contains(out, "Your runs take") {
		t.Errorf("the line stays after the old run was removed:\n%s", out)
	}
}
