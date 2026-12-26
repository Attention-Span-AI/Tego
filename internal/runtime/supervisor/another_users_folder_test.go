// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// anotherUsersFolderTable is a table whose compile took /run/user/1001 (another user's whole memory file system) as out
// of reach (ADR 0174 D21) and whose entries are the given ones. A real compile refuses an entry that reaches the folder;
// these tests build the table a later feature that adds reach would hand the supervisor, and so show the folder is
// still kept out of every grant.
func anotherUsersFolderTable(write, ask []agent.FSRule) *agent.RuleTable {
	alice := uint32(1001)
	rt := testPolicy(nil, write, nil).Rules
	rt.FSAsk = ask
	rt.RootOnlyPlaces = []agent.RootOnlyPlace{{Path: "/run/user/1001/sysroot/nix/.ro-store", Dir: "/run/user/1001", Mode: 0o700,
		Mount: "/run/user/1001", FSType: "tmpfs", OwnerUID: &alice, Twins: []string{"/srv/twin"}}}
	return rt
}

func writeRule(p string) agent.FSRule {
	return agent.FSRule{Path: p, Resolved: p, Kind: agent.FSWrite, Raw: p}
}
func askRule(p string) agent.FSRule {
	return agent.FSRule{Path: p, Resolved: p, Kind: agent.FSAsk, Raw: p}
}

// TestPolicyRefusesAGrantThatReachesAnotherUsersFolder: the table the supervisor is built from is asked conditions G and I
// again. A write or ask entry at, over or inside the folder, or at, over or inside another mount of its file system, is an
// unusable policy; an entry elsewhere, and a root-owned folder of D16, are not.
func TestPolicyRefusesAGrantThatReachesAnotherUsersFolder(t *testing.T) {
	for name, rt := range map[string]*agent.RuleTable{
		"a write entry over it":              anotherUsersFolderTable([]agent.FSRule{writeRule("/run")}, nil),
		"a write entry at it":                anotherUsersFolderTable([]agent.FSRule{writeRule("/run/user/1001")}, nil),
		"a write entry inside it":            anotherUsersFolderTable([]agent.FSRule{writeRule("/run/user/1001/x")}, nil),
		"an ask scope over it":               anotherUsersFolderTable(nil, []agent.FSRule{askRule("/run/user")}),
		"an ask scope inside it":             anotherUsersFolderTable(nil, []agent.FSRule{askRule("/run/user/1001/x")}),
		"a write entry inside another mount": anotherUsersFolderTable([]agent.FSRule{writeRule("/srv/twin/out")}, nil),
		"an entry that resolves into it":     anotherUsersFolderTable([]agent.FSRule{{Path: "/p/link", Resolved: "/run/user/1001/x", Kind: agent.FSWrite}}, nil),
	} {
		pol := testPolicy(nil, nil, nil)
		pol.Rules = rt
		if err := pol.Validate(); !errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), "another user's folder") {
			t.Errorf("%s: Validate = %v, want ErrPolicy naming another user's folder", name, err)
		}
	}
	ok := anotherUsersFolderTable([]agent.FSRule{writeRule("/p/out"), writeRule("/run/user/1002/x")}, []agent.FSRule{askRule("/srv/held")})
	pol := testPolicy(nil, nil, nil)
	pol.Rules = ok
	if err := pol.Validate(); err != nil {
		t.Errorf("entries elsewhere: %v", err)
	}
	root := ok
	root.RootOnlyPlaces[0].OwnerUID = nil
	root.FS = append(root.FS, writeRule("/run/user/1001/x"))
	pol.Rules = root
	if err := pol.Validate(); err != nil {
		t.Errorf("a folder root owns is D16's, whose kernel check stands apart from G: %v", err)
	}
}

// TestAnAskScopeIsNoScopeInAnotherUsersFolder: an approval is for an operation inside a compiled fs.ask scope; a place at
// or inside another user's folder is in none, whatever a table says, so no question is asked and no approval can be given
// for it.
func TestAnAskScopeIsNoScopeInAnotherUsersFolder(t *testing.T) {
	rt := anotherUsersFolderTable(nil, []agent.FSRule{askRule("/run/user"), askRule("/srv/held"), askRule("/srv/twin")})
	for p, want := range map[string]bool{
		"/run/user/1001/x": false,
		"/run/user/1001":   false,
		"/srv/twin/held/x": false,
		"/run/user/1002/x": true,
		"/srv/held/x":      true,
	} {
		if got := fsAskRule(rt, p) != nil; got != want {
			t.Errorf("fsAskRule(%s) found a scope = %v, want %v", p, got, want)
		}
	}
}

// TestNoAlternateLiesInAnotherUsersFolder: no alternate, read or write, names a file at or inside another user's folder, even
// beneath an ask scope or a write entry a table would carry.
func TestNoAlternateLiesInAnotherUsersFolder(t *testing.T) {
	rt := anotherUsersFolderTable([]agent.FSRule{writeRule("/run/user")}, []agent.FSRule{askRule("/run/user")})
	for _, write := range []bool{false, true} {
		for _, p := range []string{"/run/user/1001/x", "/srv/twin/y"} {
			if why := alternateRefusal(rt, nil, p, write); !strings.Contains(why, "another user's folder") {
				t.Errorf("%s (write %v): %q", p, write, why)
			}
		}
	}
	if why := alternateRefusal(rt, nil, "/run/user/1002/x", true); why != "" {
		t.Errorf("a place in another user's runtime folder that was not guessed: %q", why)
	}
}
