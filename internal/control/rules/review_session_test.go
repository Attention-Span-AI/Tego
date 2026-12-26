// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestASaveIsBoundToWhatWasReviewedNotToTheSessionFolder (ADR 0156): between a Preview and its Save, what any process
// of the user does in the session folder (a gpg-agent of another GNUPGHOME binds or removes its ssh socket, a pipe or
// a dangling link appears) and a folder a run makes where the contract lets it write are no change of what was
// reviewed, and the Save goes through. A change of what the contract's rules follow from still refuses it: a rule the
// contract inherits, the machine's baseline, a file in the project that makes a new refusal, the contract's own text.
// The session folder is the test's own ($XDG_RUNTIME_DIR), which the compile inventories beside /run/user/<uid>.
func TestASaveIsBoundToWhatWasReviewedNotToTheSessionFolder(t *testing.T) {
	const inherits = "version: 0\nname: tester\nextends: base\ncommand: [sh]\nexec:\n  allow: [sh, cat]\nfs:\n  write: [./out/]\n"
	type world struct {
		f                       *fixture
		session, profile, layer string
	}
	for _, tc := range []struct {
		name string
		// setup changes the fixture before the Preview (a profile to inherit, a machine layer); change is what happens
		// between the Preview and the Save.
		setup, change func(t *testing.T, w *world)
		saved         bool
		stale         bool // refused as stale (the text is another), not for the acknowledgement
	}{
		{name: "a gpg-agent of another GNUPGHOME binds its ssh socket", saved: true, change: func(t *testing.T, w *world) {
			mknod(t, filepath.Join(w.session, "gnupg", "d.other", "S.gpg-agent.ssh"), unix.S_IFSOCK)
		}},
		{name: "a gpg-agent of another GNUPGHOME removes its ssh socket", saved: true, change: func(t *testing.T, w *world) {
			if err := os.Remove(filepath.Join(w.session, "gnupg", "d.before", "S.gpg-agent.ssh")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "the user's own gpg-agent binds its ssh socket", saved: true, change: func(t *testing.T, w *world) {
			mknod(t, filepath.Join(w.session, "gnupg", "S.gpg-agent.ssh"), unix.S_IFSOCK)
		}},
		{name: "a keyring's folder appears in the session folder", saved: true, change: func(t *testing.T, w *world) {
			if err := os.Mkdir(filepath.Join(w.session, "keyring"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a pipe appears in the session folder", saved: true, change: func(t *testing.T, w *world) {
			mknod(t, filepath.Join(w.session, "a-pipe"), unix.S_IFIFO)
		}},
		{name: "a pipe appears in a folder of the session folder that the contract lets the run write", saved: true,
			setup: func(t *testing.T, w *world) {
				writeFile(t, w.f.contract, "version: 0\nname: tester\ncommand: [sh]\nexec:\n  allow: [sh, cat]\nfs:\n  write: [./out/, "+filepath.Join(w.session, "units")+"/]\n")
			},
			change: func(t *testing.T, w *world) { mknod(t, filepath.Join(w.session, "units", "a-pipe"), unix.S_IFIFO) }},
		{name: "a dangling link appears in a folder of the session folder", saved: true, change: func(t *testing.T, w *world) {
			if err := os.Symlink("0123456789abcdef", filepath.Join(w.session, "units", "invocation:x.scope")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a run makes a folder where the contract lets it write", saved: true, change: func(t *testing.T, w *world) {
			if err := os.Mkdir(filepath.Join(w.f.proj, "out", "made-by-the-run"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a .env file appears in the project", change: func(t *testing.T, w *world) {
			writeFile(t, filepath.Join(w.f.proj, ".env"), "TOKEN=x\n")
		}},
		{name: "a rule the contract inherits changes",
			setup: func(t *testing.T, w *world) {
				profiles := filepath.Join(w.f.dir, "profiles")
				if err := os.Mkdir(profiles, 0o700); err != nil {
					t.Fatal(err)
				}
				w.profile = filepath.Join(profiles, "base.yaml")
				writeFile(t, w.profile, "fs:\n  deny_read: [./secret/]\n")
				w.f.s.Machine.Profiles.Value = profiles
				writeFile(t, w.f.contract, inherits)
			},
			change: func(t *testing.T, w *world) { writeFile(t, w.profile, "fs:\n  deny_read: []\n") }},
		{name: "the machine's baseline changes",
			setup: func(t *testing.T, w *world) {
				if err := os.Chmod(w.f.dir, 0o700); err != nil {
					t.Fatal(err)
				}
				w.layer = filepath.Join(w.f.dir, "machine.yaml")
				writeFile(t, w.layer, "version: 0\nbaseline: {env: {deny: [TOKEN]}}\n")
				m, _, err := config.LoadSources(config.Sources{EnvFile: w.layer}, w.f.s.Home, os.Geteuid(), config.TrustAbort)
				if err != nil {
					t.Fatal(err)
				}
				w.f.s.Machine = m
			},
			change: func(t *testing.T, w *world) {
				writeFile(t, w.layer, "version: 0\nbaseline: {env: {deny: [TOKEN, OTHER]}}\n")
			}},
		{name: "someone else changes the contract's own text", stale: true, change: func(t *testing.T, w *world) {
			text, err := os.ReadFile(w.f.contract)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, w.f.contract, string(text)+"# a line of someone else's\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &world{f: realFixture(t)}
			w.session = filepath.Join(w.f.dir, "session")
			for _, d := range []string{"gnupg/d.other", "gnupg/d.before", "units"} {
				if err := os.MkdirAll(filepath.Join(w.session, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			mknod(t, filepath.Join(w.session, "gnupg", "d.before", "S.gpg-agent.ssh"), unix.S_IFSOCK)
			t.Setenv("XDG_RUNTIME_DIR", w.session)
			if tc.setup != nil {
				tc.setup(t, w)
			}
			c := w.f.ref(t, w.f.contract)
			req := ChangeReq{Ref: c.Ref, Base: c.Base, Edits: []Edit{{"remove", "exec.allow", "cat"}}}
			req.Ack = changeAck(t, w.f.s, req)
			tc.change(t, w)
			a, err := w.f.s.ApplyChange(context.Background(), req)
			switch {
			case tc.saved && err != nil:
				t.Errorf("apply: %+v %v, want the Save to go through", a, err)
			case tc.stale && !errors.Is(err, ErrStale):
				t.Errorf("apply: %+v %v, want the Save refused as stale", a, err)
			case !tc.saved && !tc.stale && (err == nil || !strings.Contains(err.Error(), "inherits changed")):
				t.Errorf("apply: %+v %v, want the Save refused: what was reviewed is no longer what would be saved", a, err)
			}
		})
	}
}

// mknod makes a socket or a pipe node at path, bound by nothing: what the compile's inventory reads is the node's kind.
func mknod(t *testing.T, path string, kind uint32) {
	t.Helper()
	if err := unix.Mknod(path, kind|0o600, 0); err != nil {
		t.Fatal(err)
	}
}
