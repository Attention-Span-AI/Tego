// SPDX-License-Identifier: AGPL-3.0-only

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

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestMacCopyIsOfferedOnlyWithTheMacHelper: the Mac's tego command sets TEGO_MAC_COPY=2 only while its helper waits
// beside the guide. The value 1 is an older command, which copies any path it is asked for, so it is not asked.
func TestMacCopyIsOfferedOnlyWithTheMacHelper(t *testing.T) {
	for _, c := range []struct {
		host           guideHost
		env            string
		offered, older bool
	}{
		{hostMac, "2", true, false},
		{hostMac, "1", false, true},
		{hostMac, "", false, false},
		{hostLinux, "2", false, false},
		{hostWindows, "2", false, false},
	} {
		t.Setenv("TEGO_MAC_COPY", c.env)
		if got := macCopyOffered(c.host); got != c.offered {
			t.Errorf("host %s, TEGO_MAC_COPY=%q: offered %v, want %v", c.host, c.env, got, c.offered)
		}
		if got := macCopyOutdated(c.host); got != c.older {
			t.Errorf("host %s, TEGO_MAC_COPY=%q: outdated %v, want %v", c.host, c.env, got, c.older)
		}
	}
}

// macScript is a Mac command that acts from inside the guide's waits, on a clock that moves only there.
type macScript struct {
	t     *testing.T
	dir   string
	now   time.Time
	asked []string
}

// scriptMac replaces the guide's clock: every wait moves it on, takes a request the guide wrote, as the helper does,
// and then calls step with the time passed since the script began.
func scriptMac(t *testing.T, home string, step func(m *macScript, since time.Duration)) *macScript {
	t.Helper()
	start := time.Unix(1000, 0)
	m := &macScript{t: t, dir: filepath.Join(home, macCopyRel), now: start}
	now, after := macCopyNow, macCopyAfter
	t.Cleanup(func() { macCopyNow, macCopyAfter = now, after })
	macCopyNow = func() time.Time { return m.now }
	macCopyAfter = func(d time.Duration) <-chan time.Time {
		m.now = m.now.Add(d)
		if b, err := os.ReadFile(filepath.Join(m.dir, "request")); err == nil {
			m.asked = append(m.asked, string(b))
			if err := os.Remove(filepath.Join(m.dir, "request")); err != nil {
				t.Error(err)
			}
		}
		step(m, m.now.Sub(start))
		ch := make(chan time.Time, 1)
		ch <- m.now
		return ch
	}
	return m
}

// write puts one line in a file of the exchange, whole at once.
func (m *macScript) write(name, line string) {
	tmp := filepath.Join(m.dir, name+".tmp")
	if err := os.WriteFile(tmp, []byte(line+"\n"), 0o600); err != nil {
		m.t.Error(err)
	}
	if err := os.Rename(tmp, filepath.Join(m.dir, name)); err != nil {
		m.t.Error(err)
	}
}

// answers replies to each request in turn with the next of lines.
func answers(lines ...string) func(*macScript, time.Duration) {
	n := 0
	return func(m *macScript, _ time.Duration) {
		if len(m.asked) > n && n < len(lines) {
			m.write("response", lines[n])
			n++
		}
	}
}

// macProject runs the project question with the Mac's choice offered and input as the person's answers.
func macProject(t *testing.T, home, input string) (string, string) {
	t.Helper()
	t.Chdir(home) // not inside a project, so "This folder" is not offered
	t.Setenv("TEGO_MAC_COPY", "2")
	var out bytes.Buffer
	g := newWalk(strings.NewReader(input), &out, false)
	g.ctx = context.Background()
	dir, err := g.project("Claude Code", home, hostMac)
	if err != nil {
		t.Fatalf("project: %q, %v\n%s", dir, err, &out)
	}
	return dir, out.String()
}

// TestProjectFromMacAsksForTheWindowNotAPath: the guide asks the Mac to show its folder window and names no path; the
// person is told where to look, then how much has arrived, then where the copy is.
func TestProjectFromMacAsksForTheWindowNotAPath(t *testing.T) {
	home := t.TempDir()
	polls := 0
	m := scriptMac(t, home, func(m *macScript, _ time.Duration) {
		switch polls++; polls {
		case 1:
			m.write("progress", "1 0 window -")
		case 2:
			m.write("progress", "2 122880 copying my app")
		case 3:
			m.write("response", "ok projects/my app")
		}
	})
	dir, out := macProject(t, home, "2\n")
	if dir != filepath.Join(home, "projects", "my app") {
		t.Errorf("the project is %q", dir)
	}
	if len(m.asked) != 1 || m.asked[0] != "choose\n" {
		t.Errorf("the Mac was asked %q, want one \"choose\"", m.asked)
	}
	wantAll(t, "copy from the Mac", out,
		"A folder on my Mac", "Copied into Tego's VM. Later changes on the Mac don't sync", "A folder in Tego's VM",
		"Choose the folder in the window that opened on your Mac.",
		"Copying my app: 120 MB",
		"✓ Copied my app from your Mac to ~/projects/my app in Tego's VM",
		"Changes you make on your Mac later don't reach the VM.")
}

// TestProjectFromMacAsksAgainWhenNothingCame: a Cancel, a refused folder and a failed copy are said and the project is
// asked again with the Mac's choice; a Mac with no window or no helper drops the choice.
func TestProjectFromMacAsksAgainWhenNothingCame(t *testing.T) {
	for _, c := range []struct {
		name, answer, said string
		stays              bool
	}{
		{"cancel", "cancel", "✗ Nothing was copied", true},
		{"private folder", "error That folder holds private settings, not a project.", "✗ That folder holds private settings, not a project.", true},
		{"whole home", "error pick a project folder, not your whole home folder", "✗ Pick a project folder, not your whole home folder", true},
		{"no window", "nowindow", "✗ This Mac cannot show a window here. Open Terminal on the Mac itself and run tego setup, or clone the project in Tego's VM (tego shell) and choose My own project.", false},
		{"not understood", "ok /etc", "✗ The Mac's answer named no folder in the VM", true},
		{"no room", "full 3355443 1153433", "✗ That folder is 3.2 GB and Tego's VM has 1.0 GB free, so nothing was copied", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			if err := os.MkdirAll(filepath.Join(home, "app"), 0o755); err != nil {
				t.Fatal(err)
			}
			scriptMac(t, home, answers(c.answer))
			own := "2\n"
			if c.stays {
				own = "3\n"
			}
			dir, out := macProject(t, home, "2\n"+own+"~/app\n")
			if dir != filepath.Join(home, "app") {
				t.Errorf("the project is %q", dir)
			}
			wantAll(t, c.name, out, c.said)
			_, after, _ := strings.Cut(out, "✗ ")
			if got := strings.Contains(after, "A folder on my Mac"); got != c.stays {
				t.Errorf("the Mac's choice offered again: %v, want %v\n%s", got, c.stays, out)
			}
		})
	}
}

// TestProjectFromMacAsksBeforeReplacingAFolderInTheVM: a folder already in the VM is never overwritten unasked. No
// keeps it as it is; Yes asks the Mac to replace it with the folder just chosen, still without naming a path.
func TestProjectFromMacAsksBeforeReplacingAFolderInTheVM(t *testing.T) {
	for _, c := range []struct {
		name, answer string
		want         []string
	}{
		{"no keeps it", "1", []string{"choose\n"}},
		{"yes overwrites it", "2", []string{"choose\n", "replace\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			m := scriptMac(t, home, answers("exists projects/app", "ok projects/app"))
			dir, out := macProject(t, home, "2\n"+c.answer+"\n")
			if dir != filepath.Join(home, "projects", "app") {
				t.Errorf("the project is %q", dir)
			}
			if strings.Join(m.asked, "|") != strings.Join(c.want, "|") {
				t.Errorf("the Mac was asked %q, want %q", m.asked, c.want)
			}
			wantAll(t, c.name, out, "~/projects/app already exists in Tego's VM", "Overwrite it?")
		})
	}
}

// TestOlderMacCommandIsNotAsked: beside a Mac command from before the folder window the choice is not there, and one
// line says how to get it.
func TestOlderMacCommandIsNotAsked(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	t.Setenv("TEGO_MAC_COPY", "1")
	if err := os.MkdirAll(filepath.Join(home, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	g := newWalk(strings.NewReader("2\n~/app\n"), &out, false)
	g.ctx = context.Background()
	dir, err := g.project("Claude Code", home, hostMac)
	if err != nil || dir != filepath.Join(home, "app") {
		t.Fatalf("project: %q, %v\n%s", dir, err, &out)
	}
	if strings.Contains(out.String(), "A folder on my Mac") {
		t.Errorf("the Mac's choice is offered beside an older Mac command:\n%s", &out)
	}
	wantAll(t, "an older Mac command", out.String(), "run Tego's install line again on the Mac")
}

// TestCopyFromMacWaitsAsLongAsSignsCome: a folder that takes hours is still being copied, not a Mac that is gone.
func TestCopyFromMacWaitsAsLongAsSignsCome(t *testing.T) {
	home := t.TempDir()
	signs := 0
	scriptMac(t, home, func(m *macScript, since time.Duration) {
		if since >= 3*time.Hour {
			m.write("response", "ok projects/app")
			return
		}
		if since >= time.Duration(signs)*50*time.Second {
			signs++
			m.write("progress", strings.Repeat("1", signs%7+1)+" 1024 copying app")
		}
	})
	seen := 0
	rel, err := copyFromMac(context.Background(), home, "choose", func(macCopySign) { seen++ })
	if err != nil || rel != "projects/app" {
		t.Fatalf("copyFromMac: %q, %v after %d signs", rel, err, seen)
	}
	if seen < 200 {
		t.Errorf("%d signs were handed on over three hours", seen)
	}
}

// TestCopyFromMacGivesUpOnSilence: 60 seconds with no new sign after the last is a Mac that stopped answering, and the
// guide tells a helper that may still run to stop. A sign left unchanged is no sign.
func TestCopyFromMacGivesUpOnSilence(t *testing.T) {
	home := t.TempDir()
	var last time.Duration
	m := scriptMac(t, home, func(m *macScript, since time.Duration) {
		switch {
		case since <= 10*time.Second:
			last = since
			m.write("progress", since.String()+" 0 window -")
		default:
			m.write("progress", last.String()+" 0 window -")
		}
	})
	start := m.now
	_, err := copyFromMac(context.Background(), home, "choose", func(macCopySign) {})
	if !errors.Is(err, errMacCopyGone) {
		t.Fatalf("err %v, want errMacCopyGone", err)
	}
	if quiet := m.now.Sub(start) - last; quiet < time.Minute || quiet > time.Minute+2*macCopyPoll {
		t.Errorf("gave up %v after the last sign", quiet)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "stop")); err != nil {
		t.Errorf("the helper is not told to stop: %v", err)
	}
}

// TestCopyFromMacWithNoHelperSaysSo: a request nobody picks up ends after a few seconds and is not left behind for a
// later helper to act on.
func TestCopyFromMacWithNoHelperSaysSo(t *testing.T) {
	home := t.TempDir()
	start := time.Unix(1000, 0)
	now := start
	oldNow, oldAfter := macCopyNow, macCopyAfter
	t.Cleanup(func() { macCopyNow, macCopyAfter = oldNow, oldAfter })
	macCopyNow = func() time.Time { return now }
	macCopyAfter = func(d time.Duration) <-chan time.Time {
		now = now.Add(d)
		ch := make(chan time.Time, 1)
		ch <- now
		return ch
	}
	_, err := copyFromMac(context.Background(), home, "choose", func(macCopySign) {})
	if !errors.Is(err, errMacCopyGone) {
		t.Fatalf("err %v, want errMacCopyGone", err)
	}
	if waited := now.Sub(start); waited > macCopyPickup+2*macCopyPoll {
		t.Errorf("waited %v for a helper to take the request", waited)
	}
	if _, err := os.Stat(filepath.Join(home, macCopyRel, "request")); !os.IsNotExist(err) {
		t.Errorf("the unanswered request was left behind: %v", err)
	}
}

// TestCopyFromMacStopsWithTheGuide: Ctrl-C takes the request back and tells the Mac to end what it does.
func TestCopyFromMacStopsWithTheGuide(t *testing.T) {
	home := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	macCopyAfterWas := macCopyAfter
	t.Cleanup(func() { macCopyAfter = macCopyAfterWas })
	macCopyAfter = func(time.Duration) <-chan time.Time {
		cancel()
		return nil
	}
	if _, err := copyFromMac(ctx, home, "choose", func(macCopySign) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v, want context.Canceled", err)
	}
	dir := filepath.Join(home, macCopyRel)
	if _, err := os.Stat(filepath.Join(dir, "request")); !os.IsNotExist(err) {
		t.Errorf("the request was left behind: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "stop")); err != nil {
		t.Errorf("the helper is not told to stop: %v", err)
	}
}

func TestParseMacCopyAnswer(t *testing.T) {
	for _, c := range []struct{ in, rel, err string }{
		{"ok projects/app\n", "projects/app", ""},
		{"exists projects/app\n", "", "~/projects/app already exists in Tego's VM"},
		{"ok projects/my app \n", "projects/my app ", ""},
		{"cancel\n", "", "nothing was copied"},
		{"nowindow\n", "", "cannot show a window"},
		{"error /x isn't a folder on this Mac", "", "/x isn't a folder on this Mac"},
		{"error \x1b]0;t\a", "", `\x1b]0;t\a`},
		{"error", "", "the copy failed"},
		{"ok /etc", "", "named no folder"},
		{"ok ../escape", "", "named no folder"},
		{"ok projects/../..", "", "named no folder"},
		{"ok projects/a/b", "", "named no folder"},
		{"ok projects/..", "", "named no folder"},
		{"ok app", "", "named no folder"},
		{"ok", "", "named no folder"},
		{"what", "", "not understood"},
	} {
		rel, err := parseMacCopyAnswer(c.in)
		if rel != c.rel || (c.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%q: %q, %v; want %q, %q", c.in, rel, err, c.rel, c.err)
		}
	}
}

func TestMacCopySignWords(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"1 0 window -\n", ""},
		{"2 0 checking my app\n", "Looking at my app"},
		{"3 122880 copying my app\n", "Copying my app: 120 MB"},
		{"4 3355443 copying app\n", "Copying app: 3.1 GB"},
		{"5 10 copying a\x1b[2Jb\n", `Copying a\x1b[2Jb: 0 MB`},
		{"six lines", ""},
		{"7 -1 copying app", ""},
	} {
		s, _ := parseMacCopySign(c.in)
		if got := s.words(); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}

// TestCopyTypedInsideTheMacVMSaysWhereItRuns: tego copy is the Mac command's, and the shell the guide leaves a person in
// is the VM's.
func TestCopyTypedInsideTheMacVMSaysWhereItRuns(t *testing.T) {
	const hint = "tego copy runs on your Mac: type exit, then tego copy <name>"
	for _, c := range []struct {
		onMac string
		args  []string
		want  string
	}{
		{"1", []string{"copy"}, hint},
		{"1", []string{"copy", "app"}, hint},
		{"", []string{"copy", "app"}, `unknown command "copy"`},
		{"1", []string{"paste"}, `unknown command "paste"`},
	} {
		t.Setenv("TEGO_ON_MAC", c.onMac)
		code, _, errs := run(t, c.args...)
		if code != identity.ExitUsage || !strings.Contains(errs, c.want) {
			t.Errorf("TEGO_ON_MAC=%q tego %v: exit %d\n%s", c.onMac, c.args, code, errs)
		}
	}
}

// TestGuideSaysHowTheWorkComesBack: on a Mac, the last panel of a project in ~/projects names the command that brings
// it back; no other project and no other system has the line.
func TestGuideSaysHowTheWorkComesBack(t *testing.T) {
	home := t.TempDir()
	for _, c := range []struct {
		name string
		host guideHost
		env  string
		abs  string
		want string
	}{
		{"a copy", hostMac, "2", filepath.Join(home, "projects", "app"), "type exit, then tego copy app"},
		{"a name with a space", hostMac, "2", filepath.Join(home, "projects", "my app"), "type exit, then tego copy 'my app'"},
		{"a name that is shell", hostMac, "2", filepath.Join(home, "projects", "$(touch x)"), "type exit, then tego copy '$(touch x)'"},
		{"deeper", hostMac, "2", filepath.Join(home, "projects", "app", "web"), ""},
		{"elsewhere", hostMac, "2", filepath.Join(home, "app"), ""},
		{"an older Mac command", hostMac, "1", filepath.Join(home, "projects", "app"), ""},
		{"Linux", hostLinux, "2", filepath.Join(home, "projects", "app"), ""},
	} {
		t.Setenv("TEGO_MAC_COPY", c.env)
		for _, demo := range []bool{false, true} {
			var out bytes.Buffer
			g := newWalk(strings.NewReader(""), &out, false)
			g.nextSteps(home, c.host, guideOutcome{name: "Claude Code", agentName: "claude", abs: c.abs, demo: demo}, false)
			said := out.String()
			if c.want == "" && strings.Contains(said, "tego copy") || c.want != "" && !strings.Contains(said, c.want) {
				t.Errorf("%s (demo %v): want %q in\n%s", c.name, demo, c.want, said)
			}
		}
	}
}
