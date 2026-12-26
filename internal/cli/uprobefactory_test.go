// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestUprobeFactory is E20's wiring at the composition root. A binary with the compiled capture object
// gives Select a uprobe source at tier cgroup, and that source follows the kernel record
// (source.KernelFollower), which is how the run hands it the pinned build and the exec stream that drives
// its attaches. A binary without the object has no factory, and Select says so with a gap. Before this the
// factory was missing in every build, so every run recorded mechanism-unavailable binary=uprobe.
func TestUprobeFactory(t *testing.T) {
	m := config.Builtin()
	rt := captureTable(agent.CaptureUprobe, []agent.ModelEndpoint{{Provider: "anthropic", Host: "api.anthropic.com", Port: 443}})
	f := uprobeFactory(rt, m)
	if !bpf.Available() {
		if f != nil {
			t.Fatal("a binary without the capture object offered a uprobe factory")
		}
		return
	}
	if f == nil {
		t.Fatal("a binary with the capture object offered no uprobe factory")
	}
	sources, gaps := selectCapture(rt, m, fakeBackend{tier: backend.TierCgroup, caps: backend.Set{backend.CapCaptureModel: true}})
	defer stopAll(t, sources)
	if len(gaps) != 0 {
		t.Fatalf("gaps %+v, want none from a build that carries both mechanisms", gaps)
	}
	var up source.Source
	for _, s := range sources {
		if s.Name() == string(agent.CaptureUprobe) {
			up = s
		}
	}
	if up == nil {
		t.Fatalf("sources %v, want a uprobe source", sources)
	}
	if _, ok := up.(source.KernelFollower); !ok {
		t.Fatal("the uprobe source does not follow the kernel record, so nothing would ever drive its attaches")
	}
}

// TestUprobeBodiesCanBeSynced pins the store the factory hands the uprobe source. The source syncs whatever store has
// a Sync and cannot sync one without, so a store that lost the method would leave every captured body outside
// the ledger's durability barrier with nothing failing. A run always has a writer and so a counter, and the store it then
// gets must also count what it adds, or the bodies stand outside record.max_run_bytes. The store for a ref with no
// counter need only be syncable.
func TestUprobeBodiesCanBeSynced(t *testing.T) {
	for _, c := range []struct {
		name  string
		added *atomic.Int64
	}{
		{"a run with a writer", new(atomic.Int64)},
		{"a ref with no counter", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, ledger.BlobsDir), 0o700); err != nil {
				t.Fatal(err)
			}
			store := uprobeBlobs(source.RunRef{Dir: dir, BlobBytes: c.added})
			s, ok := store.(interface{ Sync() error })
			if !ok {
				t.Fatalf("%T has no Sync, so the uprobe source's bodies would never be made durable before run_end", store)
			}
			if err := s.Sync(); err != nil {
				t.Fatalf("Sync of an empty store: %v", err)
			}
			_, size, err := store.PutStream(strings.NewReader("a captured body"))
			if err != nil {
				t.Fatalf("PutStream: %v", err)
			}
			if c.added != nil && c.added.Load() != size {
				t.Fatalf("the run's counter is %d after a body of %d bytes, so uprobe bodies stand outside record.max_run_bytes", c.added.Load(), size)
			}
			if err := s.Sync(); err != nil {
				t.Fatalf("Sync after a body: %v", err)
			}
		})
	}
}
