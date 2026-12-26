// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestRunsPageSaysHowMuchRoomTheRunsTake: above 5 GiB the Runs page says the size and the command that removes old
// runs, once it was counted beside a request; below it says nothing.
func TestRunsPageSaysHowMuchRoomTheRunsTake(t *testing.T) {
	// counted is the foot of the Runs page once the runs, one of them with size bytes, were counted.
	counted := func(size int64) string {
		t.Helper()
		root := fixture(t)
		blobs := filepath.Join(root, harmRun, ledger.BlobsDir)
		if err := os.MkdirAll(blobs, 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(blobs, "big"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := f.Truncate(size); err != nil { // a hole: no disk is used
			t.Fatal(err)
		}
		s := newServer(t, root)
		c := login(t, s)
		get(t, s, c, "/runs") // starts the count
		testutil.Eventually(t, func() bool { return ledgerview.Open(root).RunsRoom(time.Now()).Bytes >= size }, "the runs are counted")
		return regionBody(get(t, s, c, "/runs"), "r-runs-foot")
	}
	if b := counted(6 << 30); !strings.Contains(b, "Your runs take 6.0 GiB on disk. To remove the old ones: tego gc. To keep only the last 7 days: tego gc --keep 7d") {
		t.Errorf("no line above 5 GiB:\n%s", b)
	}
	if b := counted(4 << 30); strings.Contains(b, "Your runs take") {
		t.Errorf("a line below 5 GiB:\n%s", b)
	}
}
