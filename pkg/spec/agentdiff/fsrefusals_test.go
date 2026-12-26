// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

func deny(path string, ask bool) agent.FSRule {
	return agent.FSRule{Kind: agent.FSDenyRead, Path: path, Resolved: path, AskRead: ask}
}

func tableWith(fs ...agent.FSRule) *agent.RuleTable {
	t := table()
	t.FS = fs
	return t
}

func writeGrant(path string) agent.FSRule {
	return agent.FSRule{Kind: agent.FSWrite, Path: path, Resolved: path, Access: agent.AccessWriteSet}
}

func TestReadRefusalsAreOrderedByStrictness(t *testing.T) {
	for _, tc := range []struct {
		name    string
		a, b    []agent.FSRule
		want    Direction
		allowed string
	}{
		{"a refusal added", nil, []agent.FSRule{deny("/p/secret", false)}, Narrowed, ""},
		{"a question added", nil, []agent.FSRule{deny("/p/docs", true)}, Narrowed, ""},
		{"a question made a refusal", []agent.FSRule{deny("/p/docs", true)}, []agent.FSRule{deny("/p/docs", false)}, Narrowed, ""},
		{"a refusal made a question", []agent.FSRule{deny("/p/docs", false)}, []agent.FSRule{deny("/p/docs", true)}, Widened, "Read /p/docs after asking (it was refused)"},
		{"a refusal removed", []agent.FSRule{deny("/p/secret", false)}, nil, Widened, "Read /p/secret (it was refused)"},
		{"a question removed", []agent.FSRule{deny("/p/docs", true)}, nil, Widened, "Read /p/docs without asking"},
		{"one added and one removed", []agent.FSRule{deny("/p/a", false)}, []agent.FSRule{deny("/p/b", false)}, Widened, "Read /p/a (it was refused)"},
		{"unchanged", []agent.FSRule{deny("/p/a", false)}, []agent.FSRule{deny("/p/a", false)}, Unchanged, ""},
		// A question that goes beneath a folder that is now refused loses nothing: the refusal covers it.
		{"a nested question under a new refusal", []agent.FSRule{deny("/p/b", true), deny("/p/b/x", true)}, []agent.FSRule{deny("/p/b", false)}, Narrowed, ""},
		{"a nested question under a new question", []agent.FSRule{deny("/p/b", true), deny("/p/b/x", true)}, []agent.FSRule{deny("/p/b", true)}, Unchanged, ""},
		{"a nested refusal under a new question", []agent.FSRule{deny("/p/b", true), deny("/p/b/x", false)}, []agent.FSRule{deny("/p/b", true)}, Widened, "Read /p/b/x (it was refused)"},
		{"a nested question under a refusal that stays", []agent.FSRule{deny("/p/b", false), deny("/p/b/x", true)}, []agent.FSRule{deny("/p/b", false)}, Unchanged, ""},
		// A grant between the refusal and the question: the question was what held the folder, and it goes.
		{"a question that goes under a nearer grant", []agent.FSRule{deny("/p/b", false), writeGrant("/p/b/w"), deny("/p/b/w/x", true)}, []agent.FSRule{deny("/p/b", false), writeGrant("/p/b/w")}, Widened, "Read /p/b/w/x without asking"},
		// A question beneath a refusal would reopen it: not ordered.
		{"a question under a refusal", []agent.FSRule{deny("/p", false)}, []agent.FSRule{deny("/p", false), deny("/p/docs", true)}, CannotClassify, ""},
		// A grant at the same place: which entry decides is not ordered here.
		{"a refusal at a grant", []agent.FSRule{writeGrant("/p/out")}, []agent.FSRule{writeGrant("/p/out"), deny("/p/out", false)}, CannotClassify, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rowResult(t, "filesystem", tableWith(tc.a...), tableWith(tc.b...))
			if r.Direction != tc.want {
				t.Fatalf("got %+v, want %s", r, tc.want)
			}
			if tc.allowed != "" && !strings.Contains(strings.Join(r.NewlyAllowed, "|"), tc.allowed) {
				t.Fatalf("missing %q in %+v", tc.allowed, r)
			}
		})
	}
}

// TestAnEntryInsideAnotherListsPlaceIsAnEntryOfItsOwn: the nearest entry decides, so a write grant covers a write grant
// beneath it only while no row of another list lies between the two, at either end included. A grant inside such a place
// is ordered as a grant of its own, added or removed; one with nothing between is covered. The same holds for the
// approval rows.
func TestAnEntryInsideAnotherListsPlaceIsAnEntryOfItsOwn(t *testing.T) {
	denyWrite := func(p string) agent.FSRule {
		return agent.FSRule{Kind: agent.FSDenyWrite, Path: p, Resolved: p, Unenforced: true}
	}
	ask := func(p string) agent.FSRule {
		return agent.FSRule{Kind: agent.FSAsk, Path: p, Resolved: p, Access: agent.AccessWriteSet}
	}
	type lists struct{ fs, denyWrite, askDenyWrite, fsAsk []agent.FSRule }
	build := func(l lists) *agent.RuleTable {
		t := tableWith(l.fs...)
		t.DenyWrite, t.AskDenyWrite, t.FSAsk = l.denyWrite, l.askDenyWrite, l.fsAsk
		return t
	}
	for _, tc := range []struct {
		name, family string
		a, b         lists
		want, back   Direction
		allowed      string
	}{
		{"a grant inside a read refusal", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", false)}},
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", false), writeGrant("/p/b/w")}}, Widened, Narrowed, "Write /p/b/w"},
		{"a grant inside a question", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", true)}},
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", true), writeGrant("/p/b/w")}}, Widened, Narrowed, "Write /p/b/w"},
		{"a grant inside a write refusal", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p")}, denyWrite: []agent.FSRule{denyWrite("/p/b")}},
			lists{fs: []agent.FSRule{writeGrant("/p"), writeGrant("/p/b/w")}, denyWrite: []agent.FSRule{denyWrite("/p/b")}}, Widened, Narrowed, "Write /p/b/w"},
		{"a grant inside an approval scope's write refusal", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p")}, askDenyWrite: []agent.FSRule{denyWrite("/p/b")}},
			lists{fs: []agent.FSRule{writeGrant("/p"), writeGrant("/p/b/w")}, askDenyWrite: []agent.FSRule{denyWrite("/p/b")}}, Widened, Narrowed, "Write /p/b/w"},
		{"a grant inside an approval row", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p")}, fsAsk: []agent.FSRule{ask("/p/b")}},
			lists{fs: []agent.FSRule{writeGrant("/p"), writeGrant("/p/b/w")}, fsAsk: []agent.FSRule{ask("/p/b")}}, Widened, Narrowed, "Write /p/b/w"},
		{"a grant at a write refusal's own place", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p")}, denyWrite: []agent.FSRule{denyWrite("/p/b")}},
			lists{fs: []agent.FSRule{writeGrant("/p"), writeGrant("/p/b")}, denyWrite: []agent.FSRule{denyWrite("/p/b")}}, Widened, Narrowed, "Write /p/b"},
		{"a grant under a grant whose own place a write refusal holds", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p")}, denyWrite: []agent.FSRule{denyWrite("/p")}},
			lists{fs: []agent.FSRule{writeGrant("/p"), writeGrant("/p/b/w")}, denyWrite: []agent.FSRule{denyWrite("/p")}}, Widened, Narrowed, "Write /p/b/w"},
		{"a grant inside a grant with nothing between", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/q", false)}},
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/q", false), writeGrant("/p/b/w")}}, Unchanged, Unchanged, ""},
		{"a grant beside the refusal, not inside it", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", false)}},
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", false), writeGrant("/p/c/w")}}, Unchanged, Unchanged, ""},
		{"a grant above the refusal, under the first grant", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b/w", false)}},
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b/w", false), writeGrant("/p/b")}}, Unchanged, Unchanged, ""},
		{"a grant under a grant that was inside the refusal already", "filesystem",
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", false), writeGrant("/p/b/w")}},
			lists{fs: []agent.FSRule{writeGrant("/p"), deny("/p/b", false), writeGrant("/p/b/w"), writeGrant("/p/b/w/x")}}, Unchanged, Unchanged, ""},
		{"an approval row inside a read refusal", "filesystem approvals",
			lists{fs: []agent.FSRule{deny("/p/b", false)}, fsAsk: []agent.FSRule{ask("/p")}},
			lists{fs: []agent.FSRule{deny("/p/b", false)}, fsAsk: []agent.FSRule{ask("/p"), ask("/p/b/w")}}, Widened, Narrowed, "Ask to write /p/b/w"},
		{"an approval row inside a grant", "filesystem approvals",
			lists{fs: []agent.FSRule{writeGrant("/p/b")}, fsAsk: []agent.FSRule{ask("/p")}},
			lists{fs: []agent.FSRule{writeGrant("/p/b")}, fsAsk: []agent.FSRule{ask("/p"), ask("/p/b/w")}}, Widened, Narrowed, "Ask to write /p/b/w"},
		{"an approval row inside an approval row with nothing between", "filesystem approvals",
			lists{fsAsk: []agent.FSRule{ask("/p")}},
			lists{fsAsk: []agent.FSRule{ask("/p"), ask("/p/b/w")}}, Unchanged, Unchanged, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rowResult(t, tc.family, build(tc.a), build(tc.b))
			if r.Direction != tc.want || tc.allowed != "" && !slices.Contains(r.NewlyAllowed, tc.allowed) {
				t.Errorf("the entry added: %+v, want %s naming %q", r, tc.want, tc.allowed)
			}
			if r := rowResult(t, tc.family, build(tc.b), build(tc.a)); r.Direction != tc.back {
				t.Errorf("the entry removed: %+v, want %s", r, tc.back)
			}
		})
	}
}

func TestRefusalAttributeChangeCannotBeOrdered(t *testing.T) {
	a, b := tableWith(deny("/p/a", false)), tableWith(deny("/p/a", false))
	b.FS[0].Device = 7
	if r := rowResult(t, "filesystem", a, b); r.Direction != CannotClassify {
		t.Fatalf("a changed refusal row: %+v", r)
	}
}

// A built-in read refusal and a declared one at its place refuse the same reads, but only the built-in one lets an
// Adjustable run start whose directory lies there, so the change shows for such a contract.
func TestADeclaredRefusalOfAnAdjustableContractNeedsReview(t *testing.T) {
	builtIn := deny("/h/.tego", false)
	builtIn.BuiltIn = true
	a, b := tableWith(builtIn), tableWith(deny("/h/.tego", false))
	if r := rowResult(t, "filesystem", a, b); r.Direction != Unchanged {
		t.Errorf("a locked contract: %+v, want unchanged", r)
	}
	a.Live, b.Live = &agent.LiveTable{}, &agent.LiveTable{}
	if r := rowResult(t, "filesystem", a, b); r.Direction != CannotClassify {
		t.Errorf("an Adjustable contract: %+v, want cannot classify", r)
	}
}

// A write refusal at a built-in one's place is reopened by a write entry beneath it when the contract declared it, and
// not when it is built in: where the two swap, the change shows.
func TestABuiltInWriteRefusalIsNotADeclaredOne(t *testing.T) {
	row := func(builtIn bool) agent.FSRule {
		return agent.FSRule{Kind: agent.FSDenyWrite, Path: "/p/.git/hooks", Resolved: "/p/.git/hooks", BuiltIn: builtIn}
	}
	with := func(rows ...agent.FSRule) *agent.RuleTable {
		rt := table()
		rt.DenyWrite = rows
		return rt
	}
	if r := rowResult(t, "filesystem protection", with(row(true)), with(row(false), row(true))); r.Direction != Unchanged {
		t.Errorf("a declared one beside the built-in one: %+v, want unchanged", r)
	}
	if r := rowResult(t, "filesystem protection", with(row(true)), with(row(false))); r.Direction != CannotClassify {
		t.Errorf("a declared one in its place: %+v, want cannot classify", r)
	}
}

func TestProtectionRowsAreOrdered(t *testing.T) {
	row := func(p string) agent.FSRule {
		return agent.FSRule{Kind: agent.FSDenyWrite, Path: p, Resolved: p, Unenforced: true}
	}
	for _, tc := range []struct {
		name string
		set  func(t *agent.RuleTable, on bool)
	}{
		{"deny_write", func(t *agent.RuleTable, on bool) {
			if on {
				t.DenyWrite = []agent.FSRule{row("/p/out/sub")}
			}
		}},
		{"approval scope protection", func(t *agent.RuleTable, on bool) {
			t.FSAsk = []agent.FSRule{{Kind: agent.FSAsk, Path: "/p/ask", Resolved: "/p/ask"}}
			if on {
				t.AskDenyWrite = []agent.FSRule{row("/p/ask/.git")}
			}
		}},
		{"refusal inside a write entry", func(t *agent.RuleTable, on bool) {
			t.Reads.Mode = agent.ReadsHeld
			if on {
				t.Reads.Nested = []agent.NestedRead{{Rule: "fs.deny_read[./out/key]", Path: "/p/out/key", Resolved: "/p/out/key"}}
			}
		}},
		{"deny_read pattern", func(t *agent.RuleTable, on bool) {
			if on {
				t.DenyReadPatterns = []agent.DenyReadPattern{{Pattern: "/p/*.pem", Rule: "fs.deny_read[./*.pem]"}}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := table(), table()
			tc.set(a, false)
			tc.set(b, true)
			if r := rowResult(t, "filesystem protection", a, b); r.Direction != Narrowed {
				t.Fatalf("added: %+v", r)
			}
			r := rowResult(t, "filesystem protection", b, a)
			if r.Direction != Widened || len(r.NewlyAllowed) != 1 || !strings.Contains(r.NewlyAllowed[0], "it was refused") && !strings.Contains(r.NewlyAllowed[0], "they were refused") {
				t.Fatalf("removed: %+v", r)
			}
			if r := rowResult(t, "filesystem protection", b, b); r.Direction != Unchanged {
				t.Fatalf("equal: %+v", r)
			}
		})
	}
}

// TestAReadRefusalLeavesItsWriteEntry: the list of read refusals inside a write entry refuses nothing itself. A place that
// leaves it, or joins it, is a change where its own deny_read row goes or comes, where fs.reads: direct leaves that row
// without enforcement, and where the list becomes empty and reads are no longer held.
func TestAReadRefusalLeavesItsWriteEntry(t *testing.T) {
	const gone, unheld, basic = "Read /w/.env (it was refused)", "Read protected files that are made or linked during a run, at Basic protection (they were refused)",
		"Read /w/.env at Basic protection (it was refused)"
	nested := func(p string) agent.NestedRead {
		return agent.NestedRead{Rule: "fs.deny_read[" + p + "]", Path: p, Resolved: p, Write: "/w", WriteResolved: "/w"}
	}
	row, question, elsewhere := deny("/w/.env", false), deny("/w/.env", true), deny("/w/.env", false)
	elsewhere.Resolved = "/x/.env"
	for _, tc := range []struct {
		name  string
		mode  agent.ReadsMode
		reach []backend.Tier
		stay  []agent.NestedRead // beside the one that goes
		after agent.FSRule       // the place's row once it left
		there []string           // what is opened when it leaves
		back  []string           // and when it comes back
	}{
		{"auto, its row stays and others do", agent.ReadsAuto, nil, []agent.NestedRead{nested("/w/b/.env")}, row, nil, nil},
		{"auto, its row goes", agent.ReadsAuto, nil, []agent.NestedRead{nested("/w/b/.env")}, deny("/other", false), []string{gone}, nil},
		{"auto, its row leads elsewhere", agent.ReadsAuto, nil, []agent.NestedRead{nested("/w/b/.env")}, elsewhere, []string{gone}, nil},
		{"auto, its row becomes a question", agent.ReadsAuto, nil, []agent.NestedRead{nested("/w/b/.env")}, question, []string{gone}, nil},
		{"auto, the last one", agent.ReadsAuto, nil, nil, row, []string{unheld}, nil},
		{"auto, the last one, by tier", agent.ReadsAuto, []backend.Tier{backend.TierLandlock, backend.TierBPFLSM}, nil, row, []string{unheld}, nil},
		{"auto, the last one, never at tier landlock", agent.ReadsAuto, []backend.Tier{backend.TierCgroup, backend.TierBPFLSM}, nil, row, nil, nil},
		{"no mode, the last one", "", nil, nil, row, []string{unheld}, nil},
		{"held, the last one", agent.ReadsHeld, nil, nil, row, nil, nil},
		{"direct", agent.ReadsDirect, nil, nil, row, nil, []string{basic}},
		{"direct, never at tier landlock", agent.ReadsDirect, []backend.Tier{backend.TierBPFLSM}, nil, row, nil, nil},
		{"direct, its row comes with it", agent.ReadsDirect, nil, nil, deny("/other", false), []string{gone}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := tableWith(row), tableWith(tc.after)
			for _, rt := range []*agent.RuleTable{a, b} {
				rt.Reads.Mode, rt.Reach = tc.mode, tc.reach
				rt.Reads.Nested = slices.Clone(tc.stay)
			}
			a.Reads.Nested = append(a.Reads.Nested, nested("/w/.env"))
			want := func(opened, closed []string) Direction {
				switch {
				case opened != nil:
					return Widened
				case closed != nil:
					return Narrowed
				}
				return Unchanged
			}
			if r := rowResult(t, "filesystem protection", a, b); r.Direction != want(tc.there, tc.back) || !slices.Equal(r.NewlyAllowed, tc.there) {
				t.Errorf("it leaves: %+v, want %q", r, tc.there)
			}
			if r := rowResult(t, "filesystem protection", b, a); r.Direction != want(tc.back, tc.there) || !slices.Equal(r.NewlyAllowed, tc.back) {
				t.Errorf("it comes: %+v, want %q", r, tc.back)
			}
		})
	}
}

// The protection fields no ordering reads stay visible when they change.
func TestProtectionFieldsWithoutAnOrderingNeedReview(t *testing.T) {
	for _, field := range []string{"DenyWriteLinked", "GitDirs", "NameDeny", "NameExempt", "NameLeftOut", "OwnState", "OwnReadable", "AbsentDenyRead", "AskReadRelaxes", "BuiltInRows"} {
		t.Run(field, func(t *testing.T) {
			a, b := table(), table()
			changeValue(t, fieldValue(b, field))
			if r := rowResult(t, "filesystem protection", a, b); r.Direction != CannotClassify {
				t.Fatalf("silent changed field %s: %+v", field, r)
			}
		})
	}
}

// The held-read record's other parts (mode, name rules, aliases) have no ordering: a change shows.
func TestHeldReadsOtherPartsNeedReview(t *testing.T) {
	a, b := table(), table()
	b.Reads.Mode = "direct"
	if r := rowResult(t, "filesystem protection", a, b); r.Direction != CannotClassify {
		t.Fatalf("held-read mode: %+v", r)
	}
	b = table()
	b.Reads.Aliases = []agent.NameAlias{{Alias: "/x", Original: "/y"}}
	if r := rowResult(t, "filesystem protection", a, b); r.Direction != CannotClassify {
		t.Fatalf("held-read aliases: %+v", r)
	}
}

// A write entry added inside a listed git directory, beneath the entry that covers it, lifts the git directories' rule
// there (agent.RuleTable.GitDirLifts) while the filesystem family reads it as no wider: the protection family shows it,
// both ways. One beside the git directory changes nothing there.
func TestAWriteEntryInsideAGitDirectoryNeedsReview(t *testing.T) {
	write := func(p string) agent.FSRule {
		return agent.FSRule{Kind: agent.FSWrite, Path: p, Resolved: p, Access: agent.AccessWriteSet}
	}
	with := func(extra ...string) *agent.RuleTable {
		rt := table()
		rt.FS = []agent.FSRule{write("/w/project")}
		for _, p := range extra {
			rt.FS = append(rt.FS, write(p))
		}
		rt.GitDirs = []string{"/w/project"}
		return rt
	}
	a, b := with(), with("/w/project/main")
	if r := rowResult(t, "filesystem", a, b); r.Direction != Unchanged {
		t.Fatalf("the filesystem family reads the nested entry as %+v, want unchanged (the case this test is for)", r)
	}
	for _, pair := range [][2]*agent.RuleTable{{a, b}, {b, a}} {
		if r := rowResult(t, "filesystem protection", pair[0], pair[1]); r.Direction != CannotClassify {
			t.Errorf("a write entry inside the git directory, added or removed: %+v", r)
		}
	}
	if r := rowResult(t, "filesystem protection", with(), with("/w/other")); r.Direction != Unchanged {
		t.Errorf("a write entry outside the git directory: %+v", r)
	}
}
