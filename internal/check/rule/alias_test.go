// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// aliasLoad is the contract text as the loader reads it, aliases followed.
func aliasLoad(t *testing.T, text []byte) *agent.Contract {
	t.Helper()
	c, _, err := agent.LoadBytes(editPath, text, nil)
	if err != nil {
		t.Fatalf("load: %v\n%s", err, text)
	}
	return c
}

// TestAnEditOfASharedListIsRefused: a list that another key takes by a YAML alias is one node for both, so an edit of
// either would change both. It is refused with both keys, their lines and what to do; so is an edit in a shared section,
// and the removal of a shared entry.
func TestAnEditOfASharedListIsRefused(t *testing.T) {
	const head = "version: 0\nname: a\ncommand: [sh]\n"
	list := head + "fs:\n  write: [./]\n  deny_read: &s\n    - ./secrets\n    - ./keys\n  deny_write: *s\n"
	flow := head + "fs:\n  write: [./]\n  deny_read: &s [./secrets, ./keys]\n  deny_write: *s\n"
	entry := head + "fs:\n  write: [./]\n  deny_read:\n    - &k ./secrets\n    - ./keys\n  deny_write:\n    - *k\n    - ./other\n"
	for _, tc := range []struct {
		name, text string
		edit       Edit
		wants      []string
	}{
		{"remove from the anchored list", list, Edit{OpRemove, "fs.deny_read", "./secrets"},
			[]string{"fs.deny_read (line 6) and fs.deny_write (line 9) are one list", "&s", "*s", "write the list out in both places"}},
		{"add to the anchored list", list, Edit{OpAdd, "fs.deny_read", "./more"}, []string{"fs.deny_read (line 6) and fs.deny_write (line 9)"}},
		{"remove from the alias", list, Edit{OpRemove, "fs.deny_write", "./secrets"}, []string{"fs.deny_write (line 9) and fs.deny_read (line 6)"}},
		{"add to the alias", list, Edit{OpAdd, "fs.deny_write", "./more"}, []string{"fs.deny_write (line 9) and fs.deny_read (line 6)"}},
		{"a list in brackets", flow, Edit{OpRemove, "fs.deny_read", "./secrets"}, []string{"fs.deny_read (line 6) and fs.deny_write (line 7) are one list"}},
		{"the anchored entry", entry, Edit{OpRemove, "fs.deny_read", "./secrets"},
			[]string{"fs.deny_read (line 7) and fs.deny_write (line 10) are one entry", "&k", "*k"}},
		{"the entry taken by an alias", entry, Edit{OpRemove, "fs.deny_write", "./secrets"},
			[]string{"fs.deny_write (line 10) and fs.deny_read (line 7) are one entry"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aliasLoad(t, []byte(tc.text))
			res, err := applyEdits(t, tc.text, "/h", tc.edit)
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("the edit was made (%v):\n%s", err, res.Text)
			}
			for _, w := range tc.wants {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the refusal lacks %q: %v", w, err)
				}
			}
		})
	}
}

// TestAnEditBesideASharedListIsMade: another entry of a list with a shared one, another list of the section and an
// anchor nothing takes are edited, and nothing else of the contract changes.
func TestAnEditBesideASharedListIsMade(t *testing.T) {
	const head = "version: 0\nname: a\ncommand: [sh]\n"
	shared := head + "fs:\n  write: [./]\n  deny_read: &s\n    - ./secrets\n    - ./keys\n  deny_write: *s\n"
	entry := head + "fs:\n  write: [./]\n  deny_read:\n    - &k ./secrets\n    - ./keys\n  deny_write:\n    - *k\n    - ./other\n"
	unused := head + "fs:\n  write: [./]\n  deny_read: &s\n    - ./secrets\n    - ./keys\n  deny_write: [./other]\n"
	for _, tc := range []struct {
		name, text                 string
		edit                       Edit
		write, denyRead, denyWrite []string
	}{
		{"another list", shared, Edit{OpAdd, "fs.write", "/out"}, []string{"./", "/out"}, []string{"./secrets", "./keys"}, []string{"./secrets", "./keys"}},
		{"another entry", entry, Edit{OpRemove, "fs.deny_read", "./keys"}, []string{"./"}, []string{"./secrets"}, []string{"./secrets", "./other"}},
		{"beside an alias", entry, Edit{OpRemove, "fs.deny_write", "./other"}, []string{"./"}, []string{"./secrets", "./keys"}, []string{"./secrets"}},
		{"an anchor nothing takes", unused, Edit{OpRemove, "fs.deny_read", "./keys"}, []string{"./"}, []string{"./secrets"}, []string{"./other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := applyEdits(t, tc.text, "/h", tc.edit)
			if err != nil {
				t.Fatal(err)
			}
			fs := aliasLoad(t, res.Text).FS
			if !slices.Equal(fs.Write, tc.write) || !slices.Equal(fs.DenyRead, tc.denyRead) || !slices.Equal(fs.DenyWrite, tc.denyWrite) {
				t.Errorf("write %q deny_read %q deny_write %q, want %q %q %q\n%s", fs.Write, fs.DenyRead, fs.DenyWrite, tc.write, tc.denyRead, tc.denyWrite, res.Text)
			}
		})
	}
}

// TestARuleOnASharedListIsRefused: tego rule and the event page go through the same edit, and read an aliased list as
// the loader does: an entry it holds is there already.
func TestARuleOnASharedListIsRefused(t *testing.T) {
	const text = "version: 0\nname: a\ncommand: [sh]\nfs:\n  write: [./]\n  deny_write: &s\n    - ./secrets\n  deny_read: *s\n"
	read := func(p string) *record.Event {
		e := &record.Event{V: record.Version, Seq: 4, Run: "r-12345678-0aaaaaaaaaaaa-abcdef", Kind: record.KindFS, Verdict: record.VerdictAllow, Rule: agent.UnmatchedRule}
		if err := e.SetPayload(record.FSPayload{Op: "open", Path: p}); err != nil {
			t.Fatal(err)
		}
		return e
	}
	req := Request{Contract: []byte(text), ContractPath: editPath, Cwd: "/p/proj", Home: "/h", Action: Block, Date: "2026-12-24", Check: okCheck}
	req.Event = read("/p/proj/other.txt")
	if res, err := Apply(req); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "fs.deny_read (line 8) and fs.deny_write (line 6) are one list") {
		t.Errorf("a block in a shared list: %v %+v", err, res)
	}
	req.Event = read("/p/proj/secrets")
	if res, err := Apply(req); !errors.Is(err, ErrNothing) {
		t.Errorf("an entry the aliased list holds: %v %+v", err, res)
	}
}
