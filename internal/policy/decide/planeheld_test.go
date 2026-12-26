// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// heldNamesTable is a table compile makes for a write entry over ~/.config holding the systemd units behind the link
// ~/.config/systemd (into ~/dots, which no entry grants) and environment.d, which is not there yet (ADR 0177).
func heldNamesTable() *agent.RuleTable {
	return &agent.RuleTable{Tier: backend.TierBPFLSM,
		FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/h/.config", Raw: "~/.config", Resolved: "/h/.config", Access: agent.AccessWriteSet}},
		DenyWrite: []agent.FSRule{
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/h/.config/systemd/user", Resolved: "/h/dots/systemd/user",
				Names: []agent.HeldName{{Path: "/h/.config/systemd"}}},
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Missing: true, Path: "/h/.config/environment.d",
				Resolved: "/h/.config/environment.d", Names: []agent.HeldName{{Path: "/h/.config/environment.d", Missing: true}}},
		}}
}

// TestPlaneHoldsTheNamesOnTheWay: each held name is one Protected row the kernel keys by its folder's inode, tagged 0x8000
// with the fs row of its target, whose rule a refusal names; the bpflsm column (PlaneEvaluator) refuses removing,
// renaming and making the name, and making anything beneath a name not there, as the kernel's walk from the object up
// does, and agrees with the root model (Evaluate); a name beside them in the same folder is the write entry's.
func TestPlaneHoldsTheNamesOnTheWay(t *testing.T) {
	rt := heldNamesTable()
	rows, err := CompilePlane(rt)
	if err != nil {
		t.Fatal(err)
	}
	var held []PlaneListenRow
	for _, p := range rows.Protected {
		if p.Rule&0x8000 != 0 {
			held = append(held, p)
		}
	}
	if len(held) != 2 {
		t.Fatalf("protected rows %+v, want one per held name", rows.Protected)
	}
	for _, want := range []struct{ name, target string }{{"systemd", "/h/.config/systemd/user"}, {"environment.d", "/h/.config/environment.d"}} {
		i := slices.IndexFunc(held, func(p PlaneListenRow) bool { return p.Parent == "/h/.config" && p.Name == want.name })
		if i < 0 {
			t.Errorf("no protected row for %s in /h/.config: %+v", want.name, held)
			continue
		}
		row := held[i].Rule & 0x1fff
		if got := rows.RowName(rt, row, PlaneModify, 0); got != "fs.deny_write["+want.target+"]" {
			t.Errorf("%s: a refusal names %q, want the target's rule", want.name, got)
		}
	}
	pe := NewPlaneEvaluator(rt)
	for _, c := range []struct {
		what   string
		a      agent.Action
		refuse bool
	}{
		{"unlink the link", agent.Action{Kind: agent.ActionFSDelete, Path: "/h/.config/systemd"}, true},
		{"rename the link away", agent.Action{Kind: agent.ActionFSRename, Path: "/h/.config/systemd", DestPath: "/h/.config/old"}, true},
		{"rename onto the link", agent.Action{Kind: agent.ActionFSRename, Path: "/h/.config/x", DestPath: "/h/.config/systemd"}, true},
		{"mkdir the link's name", agent.Action{Kind: agent.ActionFSMkdir, Path: "/h/.config/systemd"}, true},
		{"make environment.d", agent.Action{Kind: agent.ActionFSMkdir, Path: "/h/.config/environment.d"}, true},
		{"write beneath environment.d", agent.Action{Kind: agent.ActionFSWrite, Path: "/h/.config/environment.d/a.conf"}, true},
		{"link onto environment.d", agent.Action{Kind: agent.ActionFSLink, Path: "/h/.config/x", DestPath: "/h/.config/environment.d"}, true},
		{"make a folder beside", agent.Action{Kind: agent.ActionFSMkdir, Path: "/h/.config/other"}, false},
		{"write a file beside", agent.Action{Kind: agent.ActionFSWrite, Path: "/h/.config/other.conf"}, false},
		{"remove a file beside", agent.Action{Kind: agent.ActionFSDelete, Path: "/h/.config/other.conf"}, false},
	} {
		plane, model := pe.Evaluate(c.a, Env{}), Evaluate(rt, c.a, backend.TierBPFLSM)
		for _, got := range []agent.EvalResult{plane, model} {
			if (got.Verdict == agent.VerdictRefused) != c.refuse {
				t.Errorf("%s: plane %+v, model %+v, want refused %v", c.what, plane, model, c.refuse)
				break
			}
		}
		if c.refuse && (plane.Rule != model.Rule || plane.Reason != model.Reason) {
			t.Errorf("%s: plane names %s (%s), the model %s (%s)", c.what, plane.Rule, plane.Reason, model.Rule, model.Reason)
		}
	}
	if got := pe.Evaluate(agent.Action{Kind: agent.ActionFSDelete, Path: "/h/.config/systemd"}, Env{}); got.Reason != record.ReasonDeleteOutsideContract {
		t.Errorf("unlink of a held link: reason %s, want the unlink hook's", got.Reason)
	}
}

// TestHeldNamesAtEveryTierOfTheModel: tier landlock and tier cgroup answer the held names as the supervisor's R15c does
// (the table's own predicate, through FSIndex), refused under the target's rule.
func TestHeldNamesAtEveryTierOfTheModel(t *testing.T) {
	rt := heldNamesTable()
	ix := NewFSIndex(rt)
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup} {
		got := Evaluate(rt, agent.Action{Kind: agent.ActionFSDelete, Path: "/h/.config/systemd"}, tier)
		if got.Verdict != agent.VerdictRefused || got.Rule != "fs.deny_write[/h/.config/systemd/user]" {
			t.Errorf("%s: unlink of a held link %+v", tier, got)
		}
	}
	if _, ok := ix.DenyWriteNameTarget("/h/.config/environment.d"); !ok {
		t.Error("the index does not hold making environment.d")
	}
	if _, ok := ix.DenyWriteTarget("/h/.config/systemd/other", false); ok {
		t.Error("the index holds a path that spells its way through a held link, which the plane never sees")
	}

	// A link reached through another link's text: ~/.config/systemd leads to /w/sd/x, sd a real folder, x a link to
	// /w/units. The folder /w/sd holds the second held name and lies on neither of the target's own chains: a rename of it
	// would carry the name off, so every column refuses it, under the target's rule, and the folder's other names stay the
	// write entry's.
	through := &agent.RuleTable{Tier: backend.TierBPFLSM,
		FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/h/.config", Raw: "~/.config", Resolved: "/h/.config", Access: agent.AccessWriteSet},
			{Kind: agent.FSWrite, Path: "/w", Raw: "/w", Resolved: "/w", Access: agent.AccessWriteSet}},
		DenyWrite: []agent.FSRule{{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/h/.config/systemd/user",
			Resolved: "/w/units/user", Names: []agent.HeldName{{Path: "/h/.config/systemd"}, {Path: "/w/sd/x"}}}}}
	pe := NewPlaneEvaluator(through)
	if pe.Err() != nil {
		t.Fatalf("the plane cannot hold the table: %v", pe.Err())
	}
	columnsAgree(t, through, pe, []heldCase{
		{"rename the folder holding the second link", agent.Action{Kind: agent.ActionFSRename, Path: "/w/sd", DestPath: "/w/sd2"}, true},
		{"rename the second link", agent.Action{Kind: agent.ActionFSRename, Path: "/w/sd/x", DestPath: "/w/sd/y"}, true},
		{"unlink the second link", agent.Action{Kind: agent.ActionFSDelete, Path: "/w/sd/x"}, true},
		{"make a name beside the second link", agent.Action{Kind: agent.ActionFSMkdir, Path: "/w/sd/y"}, false},
		{"write a file beside the folder", agent.Action{Kind: agent.ActionFSWrite, Path: "/w/notes"}, false},
	})
}

// TestADeclaredEntryNotThereAtEveryColumn: a deny_write entry of the contract's own that is not there is held by its
// names as a built-in target is, in the folder above it (ci, not there either) and through a link (link), and every
// column names the entry; a name beside each stays the write entry's.
func TestADeclaredEntryNotThereAtEveryColumn(t *testing.T) {
	entry := func(raw, path, resolved string, names ...agent.HeldName) agent.FSRule {
		return agent.FSRule{Kind: agent.FSDenyWrite, Raw: raw, Path: path, Resolved: resolved, Unenforced: true, Missing: true, Names: names}
	}
	rt := &agent.RuleTable{Tier: backend.TierBPFLSM,
		FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/w", Raw: "/w", Resolved: "/w", Access: agent.AccessWriteSet}},
		DenyWrite: []agent.FSRule{
			entry("./ci/deploy.yml", "/w/ci/deploy.yml", "/w/ci/deploy.yml", agent.HeldName{Path: "/w/ci", Missing: true}),
			entry("./link/new", "/w/link/new", "/w/real/new", agent.HeldName{Path: "/w/link"}, agent.HeldName{Path: "/w/real/new", Missing: true}),
		}}
	pe := NewPlaneEvaluator(rt)
	if pe.Err() != nil {
		t.Fatalf("the plane cannot hold the table: %v", pe.Err())
	}
	columnsAgree(t, rt, pe, []heldCase{
		{"make the folder above the entry", agent.Action{Kind: agent.ActionFSMkdir, Path: "/w/ci"}, true},
		{"make the entry", agent.Action{Kind: agent.ActionFSWrite, Path: "/w/ci/deploy.yml"}, true},
		{"rename onto the folder's name", agent.Action{Kind: agent.ActionFSRename, Path: "/w/x", DestPath: "/w/ci"}, true},
		{"make a folder beside", agent.Action{Kind: agent.ActionFSMkdir, Path: "/w/ci2"}, false},
		{"unlink the link", agent.Action{Kind: agent.ActionFSDelete, Path: "/w/link"}, true},
		{"make the entry where the link lands", agent.Action{Kind: agent.ActionFSWrite, Path: "/w/real/new"}, true},
		{"make a file beside it", agent.Action{Kind: agent.ActionFSWrite, Path: "/w/real/x"}, false},
	})
	if got := pe.Evaluate(agent.Action{Kind: agent.ActionFSMkdir, Path: "/w/ci"}, Env{}); got.Rule != "fs.deny_write[./ci/deploy.yml]" {
		t.Errorf("making the folder names %s, want the entry", got.Rule)
	}
}

// heldCase is one action of a held-names table and whether every column refuses it.
type heldCase struct {
	what   string
	a      agent.Action
	refuse bool
}

// columnsAgree holds compile --test's columns to one answer for each case: Evaluate at tiers landlock, cgroup and bpflsm
// and the plane's own rows (PlaneEvaluator), the same verdict and, for a refusal, the same rule.
func columnsAgree(t *testing.T, rt *agent.RuleTable, pe *PlaneEvaluator, cases []heldCase) {
	t.Helper()
	for _, c := range cases {
		plane := pe.Evaluate(c.a, Env{})
		if (plane.Verdict == agent.VerdictRefused) != c.refuse {
			t.Errorf("%s: the plane's rows answer %+v, want refused %v", c.what, plane, c.refuse)
		}
		for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
			model := Evaluate(rt, c.a, tier)
			if (model.Verdict == agent.VerdictRefused) != c.refuse {
				t.Errorf("%s at %s: Evaluate answers %+v, want refused %v", c.what, tier, model, c.refuse)
			}
			if c.refuse && tier == backend.TierBPFLSM && model.Rule != plane.Rule {
				t.Errorf("%s: the bpflsm column names %s, the plane's rows %s", c.what, model.Rule, plane.Rule)
			}
		}
	}
}

// TestAHeldNameWhoseTargetHasNoRowStillLoads: a target the set holds by a link in a write entry alone, its spelled path
// and where it lands both outside every write entry, still compiles for the plane (it failed CompilePlane, and tier
// cgroup then ran on the listener), with the name's protected row named by the target's rule.
func TestAHeldNameWhoseTargetHasNoRowStillLoads(t *testing.T) {
	rt := &agent.RuleTable{Tier: backend.TierBPFLSM,
		FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/w", Raw: "/w", Resolved: "/w", Access: agent.AccessWriteSet}},
		DenyWrite: []agent.FSRule{{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/h/.config/systemd/user",
			Resolved: "/x/units/user", Names: []agent.HeldName{{Path: "/w/x"}}}}}
	rows, err := CompilePlane(rt)
	if err != nil {
		t.Fatalf("CompilePlane: %v", err)
	}
	i := slices.IndexFunc(rows.Protected, func(p PlaneListenRow) bool { return p.Parent == "/w" && p.Name == "x" })
	if i < 0 {
		t.Fatalf("no protected row for /w/x: %+v", rows.Protected)
	}
	if got := rows.RowName(rt, rows.Protected[i].Rule&0x1fff, PlaneModify, 0); got != "fs.deny_write[/h/.config/systemd/user]" {
		t.Errorf("the protected row names %q, want the target's rule", got)
	}
	columnsAgree(t, rt, NewPlaneEvaluator(rt), []heldCase{
		{"unlink the held link", agent.Action{Kind: agent.ActionFSDelete, Path: "/w/x"}, true},
		{"write beside it", agent.Action{Kind: agent.ActionFSWrite, Path: "/w/y"}, false},
	})
}

// TestPlaneIndexMatchesScanWithNames: the plane rows' index (planeIndex.denyWriteIdx) gives RuleTable.DenyWriteTarget's
// answer, as a position, for every clean path and both questions, over random tables of built-in targets holding
// names (ADR 0177): a link matching its own path, a name not there what lies beneath it too, a name with ancestors what
// lies above it, and names that are not clean, which the index asks as the scan does.
func TestPlaneIndexMatchesScanWithNames(t *testing.T) {
	comps := []string{"a", "b", "ab", ".git"}
	randPath := func(r *rand.Rand) string {
		p := ""
		for range r.IntN(4) {
			p += "/" + comps[r.IntN(len(comps))]
		}
		if p == "" {
			return "/"
		}
		return p
	}
	unclean := func(r *rand.Rand, p string) string {
		switch r.IntN(8) {
		case 0:
			return p + "/"
		case 1:
			return "." + p
		}
		return p
	}
	for seed := range uint64(3000) {
		r := rand.New(rand.NewPCG(seed, 17))
		rt := &agent.RuleTable{Tier: backend.TierBPFLSM}
		for range r.IntN(6) {
			dw := agent.FSRule{Kind: agent.FSDenyWrite, Path: unclean(r, randPath(r)), Resolved: randPath(r), BuiltIn: true, Unenforced: true}
			for range r.IntN(4) {
				dw.Names = append(dw.Names, agent.HeldName{Path: unclean(r, randPath(r)), Missing: r.IntN(2) == 0})
			}
			rt.DenyWrite = append(rt.DenyWrite, dw)
		}
		px := newPlaneIndex(rt)
		for range 30 {
			p := randPath(r)
			for _, anc := range []bool{false, true} {
				want, wok := rt.DenyWriteTarget(p, anc)
				j, ok := px.denyWriteIdx(p, anc)
				if ok != wok || (ok && !reflect.DeepEqual(rt.DenyWrite[j], want)) {
					got := agent.FSRule{}
					if ok {
						got = rt.DenyWrite[j]
					}
					t.Fatalf("seed %d: denyWriteIdx(%q, %v) = %d %v (%+v), scan %+v %v\ntable %+v", seed, p, anc, j, ok, got, want, wok, rt.DenyWrite)
				}
			}
		}
	}
}

// TestAHeldNameWithNoRowBeneathAWriteEntryIsAnError: heldNames skips a name no write entry covers, which needs no row,
// and refuses rows that lack the row of one a write entry covers (linkRows always keys it), rather than leave that name
// unheld at the root tiers with no word.
func TestAHeldNameWithNoRowBeneathAWriteEntryIsAnError(t *testing.T) {
	rt := &agent.RuleTable{FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/w", Raw: "/w", Resolved: "/w", Access: agent.AccessWriteSet}},
		DenyWrite: []agent.FSRule{{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/h/.config/systemd/user",
			Resolved: "/x/units/user", Names: []agent.HeldName{{Path: "/w/x"}, {Path: "/elsewhere/y"}}}}}
	if err := (&PlaneRows{fsByPath: map[string]int{"/elsewhere/y": 0}}).heldNames(rt, newPlaneIndex(rt)); err == nil {
		t.Error("a name beneath a write entry with no row: no error")
	}
	if err := (&PlaneRows{fsByPath: map[string]int{"/w/x": 0}}).heldNames(rt, newPlaneIndex(rt)); err != nil {
		t.Errorf("a name no write entry covers, with no row: %v", err)
	}
}

// TestThePlaneKeysTheNamesCompileCounts: the plane's name rows are the deny_write set's held names and the rows
// RuleTable.PlaneNamesBeside counts (Unix listeners, the built-in refusals' names, two for one whose target is another
// name, the peers' and the run's own), so compile's fit of the held names (heldNamesFit) is the plane's own cap.
func TestThePlaneKeysTheNamesCompileCounts(t *testing.T) {
	rt := &agent.RuleTable{FS: []agent.FSRule{{Path: "/", Kind: agent.FSWrite}},
		DenyWrite: []agent.FSRule{{Path: "/work/configured", Resolved: "/actual/server", Kind: agent.FSDenyWrite, BuiltIn: true, BuiltinRule: agent.BuiltinHostIPC},
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/h/.config/systemd/user", Resolved: "/h/dots/systemd/user",
				Names: []agent.HeldName{{Path: "/h/.config/systemd"}}},
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Missing: true, Path: "/h/.config/environment.d", Resolved: "/h/.config/environment.d",
				Names: []agent.HeldName{{Path: "/h/.config/environment.d", Missing: true}}}},
		Listen: []agent.ListenRule{{Proto: agent.ProtoUnix, UnixPath: "/run/a.sock"}, {Proto: agent.ProtoUnix, UnixPath: "b", Abstract: true},
			{Proto: agent.ProtoTCP, Port: 80}},
		Builtins: &agent.BuiltinRefusals{Runtime: []string{"/work/configured", "/actual/server"}, OwnRuntime: "/run/own/tego.sock",
			Names:     []agent.BuiltinName{{Path: "builtin:/work/configured", Parent: "/work", Name: "configured", Target: "/actual/server"}},
			PeerNames: []agent.BuiltinName{{Path: "builtin-peer:/run/peer", Parent: "/run", Name: "peer"}}}}
	rows, err := CompilePlane(rt)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(rows.Protected)+len(rows.Listen), rt.PlaneNamesBeside()+2; got != want {
		t.Errorf("the plane keys %d names (%d protected, %d listeners), compile counts %d", got, len(rows.Protected), len(rows.Listen), want)
	}
	if agent.PlaneNameRows != PlaneListenRowsMax {
		t.Errorf("compile's map of names is %d, the plane's %d", agent.PlaneNameRows, PlaneListenRowsMax)
	}
}
