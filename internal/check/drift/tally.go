// SPDX-License-Identifier: AGPL-3.0-only

package drift

import (
	"encoding/hex"
	"fmt"

	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/internal/check/mirror"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// runTally is what ComputeCtx learns from a run's lines, one line at a time.
type runTally struct {
	rep *Report
	b   *buckets

	gapTally gaps.Tally
	// mcpSeen is R15's "the record could have carried an mcp event", per transport: the run names a producer of that
	// transport in run_start.parsers, or one wrote at least one mcp event of it.
	mcpSeen map[string]bool
	// readsBlind is "the record could not have carried a read": run_start's capability line has
	// record.reads_mmap_chmod false, or the run wrote gap why=unprivileged-tier, which a run_start written before the
	// capability line existed still carries.
	readsBlind bool
	// allowedBlind: run_start's capability line has record.exec_open_connect false (record: off), so the run recorded
	// refusals only and no allowed event.
	allowedBlind bool
	// fileless and dropped are R17a's lists, filled from the exec lines' own flags.
	fileless, dropped flagged
	// pairs tells a refused line that mirrors a refused action from one written on its own. It takes every line, the
	// ones the tally passes over included: its window counts lines.
	pairs mirror.Pairs
}

// newRunTally starts a tally for a run that declared rt.
func newRunTally(rt *agent.RuleTable) *runTally {
	t := &runTally{rep: &Report{Runs: 1}, b: newBuckets(), mcpSeen: map[string]bool{}}
	t.b.declare(rt)
	return t
}

// take counts one line of the ledger.
func (t *runTally) take(e *record.Event) error {
	if t.rep.Run == "" {
		t.rep.Run, t.rep.Agent = e.Run, e.Agent
	}
	l := t.pairs.TakeLine(e)
	mirrored := l.Mirror
	t.gapTally.Add(e)
	t.rep.Ended = t.rep.Ended || e.Kind == record.KindRunEnd
	switch e.Kind {
	case record.KindRunStart:
		return t.runStart(e)
	case record.KindGap:
		t.unprivilegedTierGap(e)
	case record.KindMCP:
		t.mcpStart(e)
	case record.KindSSLRequest:
		t.modelRequest(e)
		return nil
	case record.KindExec:
		t.exec(e)
	}
	if l.Tries >= 2 && e.Kind == record.KindExec && e.Verdict == record.VerdictRefused {
		return nil // another folder of a program search: its first folder's refusal counts it
	}
	t.count(e, mirrored)
	return nil
}

// runStart reads the contract hash, the parsers and the record's capabilities off the run's first line.
func (t *runTally) runStart(e *record.Event) error {
	var p record.RunStartPayload
	if err := e.DecodePayload(&p); err != nil {
		return fmt.Errorf("drift: decode run_start: %w", err)
	}
	t.rep.ContractHash = p.ContractHash
	t.rep.BestEffort = p.BestEffort
	for _, tr := range MCPTransports(p.Parsers) {
		t.mcpSeen[tr] = true
	}
	if reads, ok := p.Capabilities[string(backend.CapRecordReads)]; ok && !reads {
		t.readsBlind = true
	}
	if ex, ok := p.Capabilities[string(backend.CapRecordExecOpenNet)]; ok && !ex {
		t.allowedBlind = true
	}
	return nil
}

// unprivilegedTierGap notes the gap an unprivileged tier writes for the reads it cannot record.
func (t *runTally) unprivilegedTierGap(e *record.Event) {
	if t.readsBlind {
		return
	}
	var p record.GapPayload
	if e.DecodePayload(&p) == nil && p.What == gapWhatRecord && p.Why == gapWhyUnprivilegedTier {
		t.readsBlind = true
	}
}

// mcpStart notes the transport of an mcp line. Every line an exec-path writer wrote is a stdio server's start; one
// whose transport cannot be read is read as that.
func (t *runTally) mcpStart(e *record.Event) {
	var p record.MCPPayload
	if e.DecodePayload(&p) != nil || p.Transport != mcpHTTP {
		p.Transport = mcpStdio
	}
	t.mcpSeen[p.Transport] = true
}

// modelRequest marks the models[] entry a request went to as used. A request the forwarder or the uprobes read names
// the entry by provider (its endpoint field), and it is that entry's use, though no action verdict rides on it (R14).
// One whose endpoint cannot be read uses nothing, so the entry is still reported undone rather than assumed used.
func (t *runTally) modelRequest(e *record.Event) {
	var p struct {
		Endpoint string `json:"endpoint"`
	}
	if e.DecodePayload(&p) == nil && p.Endpoint != "" {
		t.b.use(SectionNet, modelsRule(p.Endpoint))
	}
}

// exec marks the constrained tool an allowed exec named, and lists an image the line itself says was fileless or
// dropped.
func (t *runTally) exec(e *record.Event) {
	if e.Verdict == record.VerdictAllow {
		// An exec a constrained tool's allow entry admitted names it in command_rule (ADR 0048 (8)): the entry is
		// used, beside the image rule the line counts against.
		var p struct {
			CommandRule string `json:"command_rule"`
			CommandList string `json:"command_list"`
		}
		if e.DecodePayload(&p) == nil && p.CommandRule != "" && p.CommandList == "allow" {
			t.b.use(SectionExec, "exec.allow["+p.CommandRule+"]")
		}
	}
	// An exec line says itself whether its image was fileless or dropped (R17a), whatever its verdict and whichever
	// source wrote it; the refused line that mirrors a refused exec carries neither, so no exec is listed twice.
	var p struct {
		Path     string `json:"path"`
		PathBlob string `json:"path_blob"`
		Fileless bool   `json:"fileless"`
		Dropped  bool   `json:"dropped"`
	}
	if e.DecodePayload(&p) != nil || (!p.Fileless && !p.Dropped) {
		return
	}
	name := p.Path
	if name == "" && p.PathBlob != "" {
		// The ledger stored a path over its blob threshold apart: named by its blob, as the line names it, rather than
		// as an image with no name.
		name = "path_blob:" + p.PathBlob
	}
	if p.Fileless {
		t.fileless.add(flaggedOne(name, e.Verdict))
	}
	if p.Dropped {
		t.dropped.add(flaggedOne(name, e.Verdict))
	}
}

// count adds the line to its rule's count in its section. A line with no section is counted only when it is a refusal
// written on its own: one that mirrors a refused action line before it was already counted from the action's verdict,
// and counting it again would count one occurrence twice.
func (t *runTally) count(e *record.Event, mirrored bool) {
	section, ok := sectionOf(e.Kind)
	if !ok {
		if e.Kind == record.KindRefused && !mirrored {
			t.b.count(SectionOther, e.Rule, record.VerdictRefused)
			t.rep.Actions++
		}
		return
	}
	if e.Kind == record.KindFS && e.Verdict == record.VerdictAllow && e.Authority == record.AuthorityHuman {
		var p struct {
			AlternateFor string `json:"alternate_for"`
		}
		if e.DecodePayload(&p) == nil && p.AlternateFor != "" {
			t.b.countAlternate(section, e.Rule)
			t.rep.Actions++
			return
		}
	}
	t.b.count(section, e.Rule, e.Verdict)
	t.rep.Actions++
}

// report is the tally once every line is in: the run's rules, declared against observed.
func (t *runTally) report(rt *agent.RuleTable) *Report {
	rep := t.rep
	if rt != nil && rt.Hash != ([32]byte{}) {
		rep.CurrentHash = hex.EncodeToString(rt.Hash[:])
	}
	rep.HashChanged = rep.CurrentHash != "" && rep.ContractHash != "" && rep.ContractHash != rep.CurrentHash
	t.b.fill(rep)
	rep.Undone, rep.GuardsNotExercised = t.b.splitGuards(rep.Undone)
	rep.Used = t.b.usedEntries()
	rep.UnusedMCP, rep.UnobservableMCP = splitObservedMCP(rep.UnusedMCP, rt, t.mcpSeen)
	if t.readsBlind {
		rep.Undone, rep.UnobservableFS = t.b.splitReadOnly(rep.Undone)
	}
	if t.allowedBlind {
		rep.Undone, rep.UnobservableRecord = nil, rep.Undone
	}
	rep.Fileless, rep.FilelessMore = t.fileless.result()
	rep.Dropped, rep.DroppedMore = t.dropped.result()
	rep.Gaps = t.gapTally.Counts()
	return rep
}
