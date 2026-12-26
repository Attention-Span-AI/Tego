// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// runsRoomFile holds the last count of the room the runs take, in the ledger root, so tego status counts them at most
// once an hour.
const runsRoomFile = ".runs-size"

// runsRoom is the room the runs under root take: the kept count while it stands, else a new one, which it keeps. A
// root that is not this user's keeps none, so nothing is counted there; ok is false then and where root cannot be read.
func runsRoom(ctx context.Context, root string, now time.Time) (r ledger.RunsRoom, ok bool) {
	runs, err := ledger.RunFolders(root)
	if err != nil {
		return r, false
	}
	path := filepath.Join(root, runsRoomFile)
	if b, ok := readOwnSmallFile(path); ok && json.Unmarshal(b, &r) == nil && r.Stands(runs, now) {
		return r, true
	}
	st, err := os.Stat(root)
	if err != nil {
		return r, false
	}
	if own, ok := st.Sys().(*syscall.Stat_t); !ok || own.Uid != uint32(os.Geteuid()) {
		return r, false
	}
	r = ledger.CountRunsRoom(ctx, root, runs, now)
	b, err := json.Marshal(r)
	if err != nil {
		return r, true
	}
	// Written to the one name, never through a link, as the held-label marker is. A write cut short does not parse, and
	// the next status counts again.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return r, true
	}
	_, _ = f.Write(b)
	_ = f.Close() // a lost count is counted again
	return r, true
}
