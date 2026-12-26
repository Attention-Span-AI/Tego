// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf/btf"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
)

// What recomputing the process half costs, as far as a process without root can measure it. The loads and attaches of
// its cgroup rows, D8 and the proof's loads are bpf(2) and fanotify calls that need CAP_BPF and CAP_SYS_ADMIN: only a
// guest, as root, can time them (the guest row's `probe.process` phase). What is measured here is everything around
// them: the key a run reads, the digest of its binary, the two halves read and merged, and the parse of the objects the
// cgroup rows load.

// BenchmarkKeyRead is machineRunCacheKey on this machine: the boot id, LSM list, sysctls, livepatches, the digest of the
// running binary (once per process) and the process's privilege. The digest is read from the process's memory after the
// first call.
func BenchmarkKeyRead(b *testing.B) {
	rel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		b.Skip("no /proc")
	}
	c := defaultRunCache()
	if _, ok := c.key(string(rel[:len(rel)-1]), os.Getuid()); !ok {
		b.Skip("this process's key cannot be read here")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.key(string(rel[:len(rel)-1]), os.Getuid())
	}
}

// BenchmarkBinaryDigestHash is the digest of this test binary hashed from its bytes, and BenchmarkBinaryDigestMemo the
// same read back from the memo file: the cost of a process's first key, with and without a memo from an earlier run.
func BenchmarkBinaryDigestHash(b *testing.B) {
	exe, err := os.Executable()
	if err != nil {
		b.Skip(err)
	}
	st, _ := os.Stat(exe)
	b.SetBytes(st.Size())
	// No memo to read, and none that can be written: the base directory has no cache directory below it.
	c := &runCache{base: b.TempDir(), dir: []string{"run", "tego"}, owner: os.Geteuid()}
	for i := 0; i < b.N; i++ {
		if _, err := c.binaryDigest(exe); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBinaryDigestMemo(b *testing.B) {
	exe, err := os.Executable()
	if err != nil {
		b.Skip(err)
	}
	base := b.TempDir()
	_ = os.Chmod(base, 0o755)
	_ = os.Mkdir(filepath.Join(base, "run"), 0o755)
	c := &runCache{base: base, dir: []string{"run", "tego"}, owner: os.Geteuid()}
	if _, err := c.binaryDigest(exe); err != nil {
		b.Skip(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.binaryDigest(exe); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReadHalves is both halves of a kept answer read, validated and merged, as a run in a second cgroup that
// finds its process half does.
func BenchmarkReadHalves(b *testing.B) {
	c, k := splitCache(b)
	if _, n := runSplit(c, nil); !probedInFull(n) {
		b.Fatal("setup")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, _, ok := c.loadMachine(k.machine())
		if !ok {
			b.Fatal("no machine half")
		}
		p, _, ok := c.loadProcess(*k, m.Nonce)
		if !ok {
			b.Fatal("no process half")
		}
		if _, ok := mergeRows(m.Hooks, p.Hooks); !ok {
			b.Fatal("merge")
		}
	}
}

// BenchmarkProcessHalfObjectParse is the user-space work of the process half's rows that needs no privilege: the
// cgroup_net object's parse and the stand-ins' specs. It needs the objects (the tegobpf build).
func BenchmarkProcessHalfObjectParse(b *testing.B) {
	if _, err := bpfobj.Load(bpfobj.ObjectCgroupNet); err != nil {
		b.Skipf("this build carries no objects: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := bpfobj.Load(bpfobj.ObjectCgroupNet); err != nil {
			b.Fatal(err)
		}
		_ = proofPrograms(passingPlane(""))
	}
}

// BenchmarkKernelBTFParse is the parse of the kernel's BTF that D2 does and a run that reads the machine half does not:
// what the process half's cgroup rows no longer need either (needsKernelSpec).
func BenchmarkKernelBTFParse(b *testing.B) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		b.Skip("no kernel BTF")
	}
	for i := 0; i < b.N; i++ {
		if _, err := btf.LoadSpec(defaultBTFPath); err != nil {
			b.Skip(err)
		}
	}
}
