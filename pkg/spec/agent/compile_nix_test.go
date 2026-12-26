// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withCode(ds []Diagnostic, code string) []Diagnostic {
	var out []Diagnostic
	for _, d := range ds {
		if d.Code == code {
			out = append(out, d)
		}
	}
	return out
}

// TestDaemonSocketEscape: a net.allow entry for the Nix daemon's socket is a finding, with what it gives; nothing else
// about the entry changes (it is no contradiction and no built-in refuses it); another socket, an ask entry and a
// contract with no such entry are not warned; and host_sockets: true names the socket among the ones that exist.
func TestDaemonSocketEscape(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rt, ds := f.compile(f.load(builtinAllowContract("unix:" + NixDaemonSocket)))
	got := withCode(ds, CodeDaemonSocketEscape)
	if len(got) != 1 || got[0].IsError() || got[0].Informational() {
		t.Fatalf("want one warning, got:\n%s", render(ds))
	}
	for _, want := range []string{"the Nix daemon, the system service that downloads, builds and installs software as root for any user who asks",
		"root's builds", "root's network", "programs the contract does not name", "the store", "none of it is in the run's record", "trusted-users is root"} {
		if !strings.Contains(got[0].Message, want) {
			t.Errorf("message lacks %q: %s", want, got[0].Message)
		}
	}
	if !strings.Contains(got[0].Fix, "run the nix commands (nix-shell, nix build) outside the run, or build the tools into the system first") {
		t.Errorf("the fix does not say what to do instead: %s", got[0].Fix)
	}
	if got[0].Line != 4 || got[0].Fix == "" || len(contradictions(ds)) != 0 {
		t.Errorf("position %d, fix %q, contradictions %v", got[0].Line, got[0].Fix, contradictions(ds))
	}
	if rt == nil {
		t.Fatal("the entry must compile")
	}
	for name, yaml := range map[string]string{
		"another socket":  builtinAllowContract("unix:/srv/ops/restart-app.sock"),
		"no net section":  "version: 0\nname: t\ncommand: [\"python\"]\n",
		"an ask entry":    "version: 0\nname: t\ncommand: [\"python\"]\nnet: {ask: [\"unix:" + NixDaemonSocket + "\"]}\n",
		"a tcp host only": builtinAllowContract("203.0.113.9:443"),
	} {
		if _, ds := f.compile(f.load(yaml)); hasCode(ds, CodeDaemonSocketEscape) {
			t.Errorf("%s warned:\n%s", name, render(ds))
		}
	}

	mkSocket(t, f.root, NixDaemonSocket)
	_, ds = f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nhost_sockets: true\nnet: {mode: open}\n"))
	all := withCode(ds, CodeHostSockets)
	if len(all) != 1 || !strings.Contains(all[0].Message, NixDaemonSocket+": "+NixDaemonWhat) || !strings.Contains(all[0].Fix, "run the nix commands outside the run, or build the tools into the system first") {
		t.Errorf("host_sockets: true does not name the Nix daemon:\n%s", render(ds))
	}
}

// The finding is decided by where an entry leads: a link to the socket, a link in a link, and a hard link of the socket
// (same device and inode) are the daemon too; a link to another socket is not. Guix's daemon is the same finding.
func TestDaemonSocketId(t *testing.T) {
	t.Parallel()
	// A socket fixture: the contract names socket paths below the root, and the parser refuses one past sun_path.
	f := newSocketFixture(t, strings.TrimPrefix(NixDaemonSocket, "/"))
	mkSocket(t, f.root, NixDaemonSocket)
	mkSocket(t, f.root, GuixDaemonSocket)
	mkSocket(t, f.root, "/srv/ops/restart-app.sock")
	real := filepath.Join(f.root, NixDaemonSocket)
	link := filepath.Join(f.root, "n1")
	chain := filepath.Join(f.root, "n2")
	hard := filepath.Join(f.root, "n3")
	other := filepath.Join(f.root, "o1")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(link, chain); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(real, hard); err != nil {
		t.Skipf("no hard link of a socket here: %v", err)
	}
	if err := os.Symlink(filepath.Join(f.root, "/srv/ops/restart-app.sock"), other); err != nil {
		t.Fatal(err)
	}
	for name, entry := range map[string]string{
		"a link to the socket":      link,
		"a link to that link":       chain,
		"a hard link of the socket": hard,
		"the Guix daemon":           filepath.Join(f.root, GuixDaemonSocket),
	} {
		_, ds := f.compile(f.load(builtinAllowContract("unix:" + entry)))
		if len(withCode(ds, CodeDaemonSocketEscape)) != 1 {
			t.Errorf("%s: no finding:\n%s", name, render(ds))
		}
	}
	for name, entry := range map[string]string{"a link to another socket": other, "the other socket itself": filepath.Join(f.root, "/srv/ops/restart-app.sock")} {
		if _, ds := f.compile(f.load(builtinAllowContract("unix:" + entry))); hasCode(ds, CodeDaemonSocketEscape) {
			t.Errorf("%s: a finding:\n%s", name, render(ds))
		}
	}
	// The socket not made yet, an entry that links to its name: the place it resolves to is the daemon's.
	f2 := newSocketFixture(t, "l1")
	dangling := filepath.Join(f2.root, "l1")
	if err := os.Symlink(NixDaemonSocket, dangling); err != nil {
		t.Fatal(err)
	}
	if _, ds := f2.compile(f2.load(builtinAllowContract("unix:" + dangling))); !hasCode(ds, CodeDaemonSocketEscape) {
		t.Errorf("a link to the daemon's name, with no socket there yet: no finding:\n%s", render(ds))
	}
}
