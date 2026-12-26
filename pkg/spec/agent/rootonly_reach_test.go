// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "testing"

// TestAnotherUsersFolderReach: the folder of a root_only_places item with an owner_uid, and every other mount of its file
// system, are reached by a write or ask entry at, over or inside them, and by nothing else; a root-owned folder (D16) is
// no concern of this check.
func TestAnotherUsersFolderReach(t *testing.T) {
	alice := uint32(1001)
	rt := &RuleTable{RootOnlyPlaces: []RootOnlyPlace{
		{Path: "/run/user/1001/sysroot/nix/.ro-store", Dir: "/run/user/1001", OwnerUID: &alice, Twins: []string{"/srv/twin"}},
		{Path: "/run/credentials/j/sysroot/nix/.ro-store", Dir: "/run/credentials/j", Twins: []string{"/srv/rootowned"}},
	}}
	for p, want := range map[string]string{
		"/run/user/1001": "/run/user/1001", "/run/user/1001/x/y": "/run/user/1001", "/run": "/run/user/1001", "/": "/run/user/1001",
		"/srv/twin/out": "/srv/twin", "/srv": "/srv/twin",
		"/run/user/1002": "", "/run/credentials/j/x": "", "/srv/rootowned/x": "", "/srv/other": "", "": "",
	} {
		if got := rt.AnotherUsersFolderAt(p); got != want {
			t.Errorf("AnotherUsersFolderAt(%q) = %q, want %q", p, got, want)
		}
	}
	entry := func(kind FSKind, p string) FSRule { return FSRule{Path: p, Resolved: p, Kind: kind} }
	for name, tc := range map[string]struct {
		fs, ask []FSRule
		entry   string
	}{
		"a write entry over it":        {fs: []FSRule{entry(FSWrite, "/run")}, entry: "/run"},
		"an ask scope inside it":       {ask: []FSRule{entry(FSAsk, "/run/user/1001/x")}, entry: "/run/user/1001/x"},
		"a write entry in another row": {fs: []FSRule{entry(FSWrite, "/srv/twin/out")}, entry: "/srv/twin/out"},
		"an entry that resolves in":    {fs: []FSRule{{Path: "/p/link", Resolved: "/run/user/1001/x", Kind: FSWrite}}, entry: "/run/user/1001/x"},
		"a read-only entry and a deny": {fs: []FSRule{entry(FSImplicit, "/"), entry(FSDenyRead, "/run/user/1001")}},
		"entries elsewhere":            {fs: []FSRule{entry(FSWrite, "/p/out")}, ask: []FSRule{entry(FSAsk, "/srv/held")}},
	} {
		table := *rt
		table.FS, table.FSAsk = tc.fs, tc.ask
		if got, _ := table.AnotherUsersFolderReach(); got != tc.entry {
			t.Errorf("%s: reach %q, want %q", name, got, tc.entry)
		}
	}
}
