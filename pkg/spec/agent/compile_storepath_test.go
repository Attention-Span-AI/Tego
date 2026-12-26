// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"strings"
	"testing"
)

const storeHash = "0123456789abcdfghijklmnpqrsvwxyz" // 32 characters of the alphabet a Nix store hash uses

// TestStorePathWarning: an entry that names a build in /nix/store is warned at its own line, in every section the
// contract holds paths in; a name, a path under /run/current-system/sw/bin, and a store-like path with a short or
// missing hash are not.
func TestStorePathWarning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	store := "/nix/store/" + storeHash + "-python3-3.14.10/bin/python3"
	for name, tc := range map[string]struct {
		yaml string
		key  string
	}{
		"exec.allow":   {"exec: {allow: [\"" + store + "\"]}", "exec.allow"},
		"fs.write":     {"fs: {write: [\"/nix/store/" + storeHash + "-work\"]}", "fs.write"},
		"fs.deny_read": {"fs: {deny_read: [\"/nix/store/" + storeHash + "-secret\"]}", "fs.deny_read"},
		"command":      {"", "command"},
	} {
		t.Run(name, func(t *testing.T) {
			yaml := "version: 0\nname: t\ncommand: [\"python\"]\n" + tc.yaml + "\n"
			if name == "command" {
				yaml = "version: 0\nname: t\ncommand: [\"" + store + "\"]\n"
			}
			// a store path that does not exist here is also an error (path-missing): the warning is still given
			_, ds, _ := f.compileErr(f.load(yaml))
			got := withCode(ds, CodeStorePath)
			if len(got) != 1 || got[0].IsError() || got[0].Informational() || !strings.Contains(got[0].Message, tc.key) ||
				!strings.Contains(got[0].Message, "next system update or garbage collection") ||
				!strings.Contains(got[0].Message, "write the program's name (python3, git), or its path under /run/current-system/sw/bin/") ||
				!strings.Contains(got[0].Fix, "/run/current-system/sw/bin") {
				t.Fatalf("want one %s warning, got:\n%s", CodeStorePath, render(ds))
			}
		})
	}
	for name, entry := range map[string]string{
		"a name":                   "python",
		"the profile path":         "/run/current-system/sw/bin/python3",
		"a short hash":             "/nix/store/abc-python3/bin/python3",
		"the store itself":         "/nix/store",
		"a directory of the store": "/nix/store/",
	} {
		_, ds, _ := f.compileErr(f.load("version: 0\nname: t\ncommand: [\"python\"]\nexec: {allow: [\"" + entry + "\"]}\n"))
		if hasCode(ds, CodeStorePath) {
			t.Errorf("%s warned:\n%s", name, render(ds))
		}
	}
}
