// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestASwitchedOffProtectionIsNoLevelNote: what makes a run protect less than the defaults is printed whole, though it
// shares its code with notes on how a level enforces.
func TestASwitchedOffProtectionIsNoLevelNote(t *testing.T) {
	for _, tc := range []struct{ name, rules string }{
		{"the built-in list is off", "fs:\n  write: [./out/]\n  deny_read: []\n"},
		{"anonymous images run", "exec:\n  anonymous: true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			t.Chdir(work)
			c, loaded, err := LoadBytes("c.yaml", []byte("version: 0\nname: n\ncommand: [\"/bin/true\"]\n"+tc.rules), nil)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			_, ds, err := Compile(c, config.Builtin(), Offline(), WithEnviron([]string{"PATH=/usr/bin", "HOME=" + work}))
			if err != nil {
				t.Fatalf("compile: %v %v", err, ds)
			}
			found := false
			for _, d := range append(loaded, ds...) {
				if d.Code != CodeDenyReadDisabled && (d.Code != CodeUnenforced || !regexp.MustCompile(`anonymous`).MatchString(d.Message)) {
					continue
				}
				found = true
				if d.LevelNote() {
					t.Errorf("counted in the one line: %s", d.Error())
				}
			}
			if !found {
				t.Fatalf("no such warning: %+v", append(loaded, ds...))
			}
		})
	}
}

// TestTheFileSystemUnderARuleIsALevelNote: every path of a container is on an overlay, every path of a Fedora desktop on
// btrfs. A run's start counts what that means for a rule; it does not print it for each entry.
func TestTheFileSystemUnderARuleIsALevelNote(t *testing.T) {
	for fstype, words := range map[string]string{"overlay": " is on an overlay filesystem: ", "btrfs": " is on btrfs: "} {
		t.Run(fstype, func(t *testing.T) {
			work := t.TempDir()
			t.Chdir(work)
			mounts := filepath.Join(t.TempDir(), "mountinfo")
			if err := os.WriteFile(mounts, []byte("30 1 0:26 / / rw,relatime shared:1 - "+fstype+" "+fstype+" rw\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			c, _, err := LoadBytes("c.yaml", []byte("version: 0\nname: n\ncommand: [\"/bin/true\"]\nfs:\n  write: [./out/]\n"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir("out", 0o755); err != nil {
				t.Fatal(err)
			}
			_, ds, err := Compile(c, config.Builtin(), Offline(), WithMountInfo(mounts), WithEnviron([]string{"PATH=/usr/bin", "HOME=" + work}))
			if err != nil {
				t.Fatalf("compile: %v %v", err, ds)
			}
			found := false
			for _, d := range ds {
				if !strings.Contains(d.Message, words) {
					continue
				}
				found = true
				if !d.LevelNote() || d.Class() != "warning" {
					t.Errorf("level note %v, class %q: %s", d.LevelNote(), d.Class(), d.Error())
				}
			}
			if !found {
				t.Fatalf("no %q line: %v", words, ds)
			}
		})
	}
}
