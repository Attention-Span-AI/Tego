// SPDX-License-Identifier: Apache-2.0

//go:build tegobpf

package cgroup

import (
	"runtime"
	"testing"
	"time"

	ebpfbindings "github.com/attention-span-ai/tego/internal/bpf"
)

// TestParallelLoadMemory is what parallel loads add to the launcher's own heap, with the compiled objects and no
// privilege: one copy of the object's spec per thread (loadParallel), measured on the largest object. The kernel's
// side (the verifier's working memory for each load in flight) is not visible here and is measured by the guest row
// (MemAvailable's low point of a cold launch, sequential against parallel); issue 67's launchers are 86 to 110 MB.
func TestParallelLoadMemory(t *testing.T) {
	spec, err := ebpfbindings.Load(ebpfbindings.ObjectTraceProc)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	copies := make([]any, 0, maxLoadThreads)
	for range maxLoadThreads {
		copies = append(copies, ebpfbindings.CopySpec(spec))
	}
	took := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	runtime.KeepAlive(copies)
	t.Logf("%d copies of trace_proc's spec (%d programs): +%d KiB of heap, %v", maxLoadThreads, len(spec.Programs), grown>>10, took)
	if grown > 64<<20 {
		t.Errorf("%d spec copies hold %d MiB of heap: a launcher of 86 to 110 MB cannot carry that", maxLoadThreads, grown>>20)
	}
}
