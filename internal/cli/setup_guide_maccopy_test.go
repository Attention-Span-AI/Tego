// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMacCopyIsOfferedOnlyWithTheMacHelper: the Mac's tego command sets TEGO_MAC_COPY=1 only while its helper waits
// beside the guide, so the choice never appears where no one could make the copy.
func TestMacCopyIsOfferedOnlyWithTheMacHelper(t *testing.T) {
	for _, c := range []struct {
		host guideHost
		env  string
		want bool
	}{{hostMac, "1", true}, {hostMac, "", false}, {hostLinux, "1", false}, {hostWindows, "1", false}} {
		t.Setenv("TEGO_MAC_COPY", c.env)
		if got := macCopyOffered(c.host); got != c.want {
			t.Errorf("host %s, TEGO_MAC_COPY=%q: offered %v, want %v", c.host, c.env, got, c.want)
		}
	}
}

// fakeMacHelper answers the guide's requests as the Mac command does, until ctx ends: answer maps a typed path to its
// answer line. It returns the paths it was asked for.
func fakeMacHelper(ctx context.Context, t *testing.T, home string, answer func(typed string) string) <-chan []string {
	t.Helper()
	done := make(chan []string, 1)
	dir := filepath.Join(home, macCopyRel)
	go func() {
		var asked []string
		defer func() { done <- asked }()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			b, err := os.ReadFile(filepath.Join(dir, "request"))
			if err != nil {
				continue
			}
			_ = os.Remove(filepath.Join(dir, "request"))
			typed := strings.TrimSpace(string(b))
			asked = append(asked, typed)
			tmp := filepath.Join(dir, "response.tmp")
			_ = os.WriteFile(tmp, []byte(answer(typed)+"\n"), 0o600)
			_ = os.Rename(tmp, filepath.Join(dir, "response"))
		}
	}()
	return done
}

// TestProjectFromMacCopiesThroughTheMacCommand: the person picks "A folder on my Mac", types a path the Mac refuses,
// sees why in one line, types another, and the guide goes on with the copy's folder in the VM and the sync note.
func TestProjectFromMacCopiesThroughTheMacCommand(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home) // not inside a project, so "This folder" is not offered
	t.Setenv("TEGO_MAC_COPY", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	asked := fakeMacHelper(ctx, t, home, func(typed string) string {
		if typed != "~/code/app" {
			return "error " + typed + " isn't a folder on this Mac"
		}
		if err := os.MkdirAll(filepath.Join(home, "projects", "app"), 0o755); err != nil {
			t.Error(err)
		}
		return "ok projects/app"
	})
	var out bytes.Buffer
	g := newWalk(strings.NewReader("2\n~/nope\n~/code/app\n"), &out, false)
	g.ctx = ctx
	dir, test, err := g.project("Claude Code", home, hostMac)
	cancel()
	if err != nil || test || dir != filepath.Join(home, "projects", "app") {
		t.Fatalf("project: %q, test %v, %v\n%s", dir, test, err, &out)
	}
	if got := <-asked; strings.Join(got, ",") != "~/nope,~/code/app" {
		t.Errorf("the Mac was asked for %q", got)
	}
	wantAll(t, "copy from the Mac", out.String(),
		"A folder on my Mac", "Copied into Tego's VM. Later changes on the Mac don't sync", "A folder in Tego's VM",
		"✗ ~/nope isn't a folder on this Mac",
		"✓ Copied ~/code/app to ~/projects/app in Tego's VM",
		"Changes you make on your Mac later don't reach the VM.")
}

// TestCopyFromMacWithNoHelperSaysSo: a request nobody picks up ends in one line that says what to do, and is not left
// behind for a later helper to act on.
func TestCopyFromMacWithNoHelperSaysSo(t *testing.T) {
	home := t.TempDir()
	old := macCopyPickup
	macCopyPickup = 50 * time.Millisecond
	t.Cleanup(func() { macCopyPickup = old })
	_, err := copyFromMac(context.Background(), home, "~/code/app", false)
	if !errors.Is(err, errMacCopyGone) {
		t.Fatalf("err %v, want errMacCopyGone", err)
	}
	if _, err := os.Stat(filepath.Join(home, macCopyRel, "request")); !os.IsNotExist(err) {
		t.Errorf("the unanswered request was left behind: %v", err)
	}
}

// TestProjectWithoutAnAnsweringMacOffersTheOthers: when the Mac's command never picks up the request, the guide says
// so in one line and asks the project question again without "A folder on my Mac", instead of ending tego start.
func TestProjectWithoutAnAnsweringMacOffersTheOthers(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	t.Setenv("TEGO_MAC_COPY", "1")
	old := macCopyPickup
	macCopyPickup = 50 * time.Millisecond
	t.Cleanup(func() { macCopyPickup = old })
	if err := os.MkdirAll(filepath.Join(home, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// 2: A folder on my Mac; then, asked again with two choices, 2: My own project.
	g := newWalk(strings.NewReader("2\n~/code/app\n2\n~/app\n"), &out, false)
	g.ctx = context.Background()
	dir, _, err := g.project("Claude Code", home, hostMac)
	if err != nil || dir != filepath.Join(home, "app") {
		t.Fatalf("project: %q, %v\n%s", dir, err, &out)
	}
	got := out.String()
	wantAll(t, "a Mac that does not answer", got, "✗ The tego command on your Mac didn't answer, so nothing was copied")
	if _, after, _ := strings.Cut(got, "didn't answer"); strings.Contains(after, "A folder on my Mac") {
		t.Errorf("the Mac choice was offered again after the Mac stopped answering:\n%s", got)
	}
}

// TestProjectFromMacAsksBeforeReplacingAFolderInTheVM: a folder already in the VM is never overwritten unasked. No
// keeps it as it is (nothing copied again); Yes has the Mac's copy replace it (asked as "replace").
func TestProjectFromMacAsksBeforeReplacingAFolderInTheVM(t *testing.T) {
	for _, c := range []struct {
		name, answer string
		replaced     bool
	}{{"no keeps it", "1", false}, {"yes overwrites it", "2", true}} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			t.Chdir(home)
			t.Setenv("TEGO_MAC_COPY", "1")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			asked := fakeMacHelper(ctx, t, home, func(req string) string {
				if strings.HasSuffix(req, "\nreplace") {
					return "ok projects/app"
				}
				return "exists projects/app"
			})
			var out bytes.Buffer
			g := newWalk(strings.NewReader("2\n~/code/app\n"+c.answer+"\n"), &out, false)
			g.ctx = ctx
			dir, _, err := g.project("Claude Code", home, hostMac)
			cancel()
			if err != nil || dir != filepath.Join(home, "projects", "app") {
				t.Fatalf("project: %q, %v\n%s", dir, err, &out)
			}
			got := <-asked
			want := []string{"~/code/app"}
			if c.replaced {
				want = append(want, "~/code/app\nreplace")
			}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("the Mac was asked %q, want %q", got, want)
			}
			wantAll(t, c.name, out.String(), "~/projects/app already exists in Tego's VM", "Overwrite it?")
		})
	}
}

func TestParseMacCopyAnswer(t *testing.T) {
	for _, c := range []struct{ in, rel, err string }{
		{"ok projects/app\n", "projects/app", ""},
		{"exists projects/app", "", "~/projects/app already exists in Tego's VM"},
		{"ok projects/my app", "projects/my app", ""},
		{"error /x isn't a folder on this Mac", "", "/x isn't a folder on this Mac"},
		{"error", "", "the copy failed"},
		{"ok /etc", "", "named no folder"},
		{"ok ../escape", "", "named no folder"},
		{"ok projects/../..", "", "named no folder"},
		{"ok", "", "named no folder"},
		{"what", "", "not understood"},
	} {
		rel, err := parseMacCopyAnswer(c.in)
		if rel != c.rel || (c.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%q: %q, %v; want %q, %q", c.in, rel, err, c.rel, c.err)
		}
	}
}
