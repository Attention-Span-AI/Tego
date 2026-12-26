// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
)

// The load proof (the process half, machinecache.go). A run that reads the machine half reads what the
// writer's loads showed: the real tracing and plane programs passed the verifier and attached. Whether this
// asker may do the same is a fact about the asker, not the machine: a label that refuses bpf(2) to a confined
// domain, or another tool's BPF LSM program that judges a load by its program type, answers per process. The proof
// is one tiny load of each program type the build uses and one creation of each plain map type, never attached, so
// it costs about a millisecond each, leaves no link to close and waits for no grace period.
//
// What it does not do: it substitutes nothing for a row. The rows stay the real programs', loaded and attached by
// the writer (machine half) and, for the cgroup programs, by this asker (the process half). The proof establishes
// the asker's permission to load a type, and only that. A type this asker is refused here is a proof that failed,
// and a failed proof is no answer: the run probes in full, as before the split.

// proofRowPrefix starts every proof row's name.
const proofRowPrefix = "proof/"

// proofMapTypes are the plain map types the proof creates, one tiny map of each. The build's other types (the
// storage maps, whose creation needs BTF-described values, the maps of maps and the program arrays) are created by
// Prepare's real loads, which fail closed (exit 125) for an asker the kernel refuses them.
var proofMapTypes = []struct {
	name string
	spec ebpf.MapSpec
}{
	{"hash", ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
	{"array", ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
	{"lru_hash", ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
	{"percpu_array", ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
	{"ringbuf", ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 4096}},
}

// proofProgram is one stand-in program of a type the build loads.
type proofProgram struct {
	name string
	spec *ebpf.ProgramSpec
}

// proofPrograms are the stand-ins for every program type this build loads through the asker's own permission and
// that the process half does not load for real: one tracing program of each attach type D7's tracing rows use
// (fentry, fexit and a BTF tracepoint), one syscall tracepoint program, and one program of each decision-plane
// mode the machine half says passed (an LSM program, and a tracing program that modifies a return). The cgroup
// programs are the process half's own rows. Each is the hook's minimal stand-in (minimalProgram).
func proofPrograms(plane *PlaneState) []proofProgram {
	var out []proofProgram
	seen := map[hookKind]bool{}
	for _, h := range hooks {
		switch h.kind {
		case hookFEntry, hookFExit, hookRawTP, hookTracepoint:
		default:
			continue
		}
		if h.optional || seen[h.kind] {
			continue
		}
		seen[h.kind] = true
		out = append(out, proofProgram{proofRowPrefix + "program/" + h.Name, minimalProgram(h)})
	}
	if plane == nil || len(bpfobj.PlaneHooks) == 0 {
		return out
	}
	for _, m := range plane.Modes {
		if !m.OK {
			continue
		}
		ps := &ebpf.ProgramSpec{Name: "tego_probe", License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}}
		switch m.Mode {
		case bpfobj.PlaneLSM:
			ps.Type, ps.AttachType, ps.AttachTo = ebpf.LSM, ebpf.AttachLSMMac, bpfobj.PlaneHooks[0].LSM
		case bpfobj.PlaneFmodRet:
			ps.Type, ps.AttachType, ps.AttachTo = ebpf.Tracing, ebpf.AttachModifyReturn, bpfobj.PlaneHooks[0].Security
		default:
			continue
		}
		out = append(out, proofProgram{proofRowPrefix + "plane/" + string(m.Mode), ps})
	}
	return out
}

// probeLoadProof loads and closes each proof program and creates and closes each proof map, and returns one row per
// load, in a fixed order. A row that did not load says why.
func probeLoadProof(plane *PlaneState) []HookResult {
	memlockOnce.Do(raiseMemlock)
	var rows []HookResult
	for _, p := range proofPrograms(plane) {
		r := HookResult{Hook: p.name, StandIn: true, BTF: true}
		prog, err := ebpf.NewProgram(p.spec)
		if err != nil {
			r.Detail = "load: " + verifierTail(err)
		} else {
			r.Loaded = true
			_ = prog.Close()
		}
		rows = append(rows, r)
	}
	for _, m := range proofMapTypes {
		spec := m.spec
		spec.Name = "tego_probe"
		r := HookResult{Hook: proofRowPrefix + "map/" + m.name, StandIn: true, BTF: true}
		mp, err := ebpf.NewMap(&spec)
		if err != nil {
			r.Detail = "create: " + err.Error()
		} else {
			r.Loaded = true
			_ = mp.Close()
		}
		rows = append(rows, r)
	}
	return rows
}

// proofHolds reports whether every row of a load proof loaded, and says the first that did not. An empty proof holds
// nothing: a process that proved no load has proved nothing.
func proofHolds(rows []HookResult) (bool, string) {
	if len(rows) == 0 {
		return false, "no load was tried"
	}
	for _, r := range rows {
		if !r.Loaded {
			return false, fmt.Sprintf("%s: %s", r.Hook, r.Detail)
		}
	}
	return true, ""
}
