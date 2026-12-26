// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// What a removal leaves behind is judged from outside: the file as the person finds it, the units the service manager
// still knows, and the last screen. These tests are the audit's own questions asked of runUninstall.

// the units of the docs' example set as a person writes them by hand: the timer's description is their own wording.
const (
	rigGCService = "[Unit]\nDescription=Tego retention pass\n[Service]\nType=oneshot\nExecStart=%h/.local/bin/tego gc\n"
	rigGCTimer   = "[Unit]\nDescription=Tego retention pass, daily\n[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n"
	rigAgentUnit = "[Unit]\nDescription=Tego agent %i\n[Service]\nExecStart=%h/.local/bin/tego run --service %i\n[Install]\nWantedBy=default.target\n"
)

// rigServices makes the person's services of the audit: the template copy, one instance, the gc service and its timer.
func rigServices(r *uninstallRig) {
	write(r.t, r.path(".config/systemd/user/tego-agent@.service"), rigAgentUnit)
	write(r.t, r.path(".config/systemd/user/tego-gc.service"), rigGCService)
	write(r.t, r.path(".config/systemd/user/tego-gc.timer"), rigGCTimer)
	write(r.t, r.path(".local/share/systemd/timers/stamp-tego-gc.timer"), "")
	r.units.present["tego-agent@fp-svc.service"] = true
}

// anyOfTegosUnitsLeft lists the tego-* units the fake service manager still knows.
func anyOfTegosUnitsLeft(r *uninstallRig) []string {
	var left []string
	for n := range r.units.present {
		left = append(left, n)
	}
	return left
}

// TestUninstallEnterAtEveryQuestionNeverLeavesAUnitWithoutItsProgram is issue 127: the person answers Enter at every
// question, the services stay, and the programs those services run must stay with them. The last screen must not say
// "removed" while a service still starts, and must name the one command that finishes the removal.
func TestUninstallEnterAtEveryQuestionNeverLeavesAUnitWithoutItsProgram(t *testing.T) {
	r := newRig(t)
	rigServices(r)
	if code := r.run("\n\n\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	for _, rel := range []string{".local/bin/tego", ".local/bin/tego-control"} {
		if !r.exists(rel) {
			t.Errorf("%s was removed while tego-agent@fp-svc and tego-gc.timer still run it:\n%s", rel, out)
		}
	}
	if !r.units.present["tego-agent@fp-svc.service"] {
		t.Errorf("Enter stopped the person's service")
	}
	last := out[strings.LastIndex(out, "Tego is"):]
	if !strings.HasPrefix(last, "Tego is not fully removed") {
		t.Errorf("the last screen does not say that something remains:\n%s", out)
	}
	for _, want := range []string{"tego-agent@fp-svc.service", "tego-gc.timer", "~/.local/bin/tego", "tego uninstall --stop-agents"} {
		if !strings.Contains(last, want) {
			t.Errorf("the last screen lacks %q:\n%s", want, last)
		}
	}
	if strings.Contains(out, "Tego is removed") {
		t.Errorf("the screen says \"Tego is removed\" while a service of Tego's stays:\n%s", out)
	}
	// the command it names finishes the job, in one go
	r.env.stopAgents, r.env.yes, r.env.interactive = true, true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("the named command: exit %d\n%s", code, r.out)
	}
	if got := anyOfTegosUnitsLeft(r); len(got) != 0 {
		t.Errorf("units still known after the one command: %v", got)
	}
	if r.exists(".local/bin/tego") || r.exists(".local/bin/tego-control") {
		t.Errorf("the programs stay after the one command that finishes the removal")
	}
	if strings.Contains(r.out.String(), "keep your services") {
		t.Errorf("--stop-agents says the programs may stay with the services, which it removes:\n%s", r.out)
	}
	if !strings.Contains(r.out.String(), "Tego is removed") || strings.Contains(r.out.String(), "not fully") {
		t.Errorf("the finished removal does not say so:\n%s", r.out)
	}
}

// TestUninstallLeavesNoUnitWhoseProgramIsGone walks every combination of the three answers (and the script flags): after
// any of them, if a unit that starts tego is still known, the programs are still there; and "Tego is removed" is only
// said when no such unit is.
func TestUninstallLeavesNoUnitWhoseProgramIsGone(t *testing.T) {
	for _, answers := range []string{"y\ny\ny\n", "y\ny\nn\n", "y\nn\ny\n", "y\nn\nn\n", "y\n\n\n", "n\n", "\n\n\n"} {
		for _, copies := range []bool{false, true} {
			r := newRig(t)
			r.units.present["tego-agent@fp-svc.service"] = true
			if copies {
				rigServices(r)
			}
			r.run(answers)
			programs := r.exists(".local/bin/tego") && r.exists(".local/bin/tego-control")
			startsTego := false
			for n := range r.units.present {
				if strings.HasPrefix(n, "tego-agent@") || n == "tego-gc.timer" || n == "tego-gc.service" {
					startsTego = true
				}
			}
			if startsTego && !programs && !(r.exists(".local/bin/tego") || r.exists(".local/bin/tego-control")) {
				t.Errorf("answers %q (copies %v): a unit that starts tego is known and the programs are gone\n%s", answers, copies, r.out)
			}
			if startsTego && strings.Contains(r.out.String(), "Tego is removed") {
				t.Errorf("answers %q (copies %v): the screen says removed while a unit stays\n%s", answers, copies, r.out)
			}
		}
	}
}

// TestUninstallYesToEverythingRemovesTheUnitsAndTheirProgramsTogether is issue 128: the service, its timer, the template
// and the instance go in the same step, whatever the person wrote in the timer's description, and the timer's stamp
// goes with the timer.
func TestUninstallYesToEverythingRemovesTheUnitsAndTheirProgramsTogether(t *testing.T) {
	r := newRig(t)
	rigServices(r)
	if code := r.run("y\ny\ny\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if got := anyOfTegosUnitsLeft(r); len(got) != 0 {
		t.Errorf("units still known: %v\n%s", got, out)
	}
	for _, rel := range []string{".config/systemd/user/tego-gc.timer", ".config/systemd/user/tego-gc.service", ".config/systemd/user/tego-agent@.service",
		".local/share/systemd/timers/stamp-tego-gc.timer", ".local/bin/tego", ".local/bin/tego-control"} {
		if r.exists(rel) {
			t.Errorf("%s is still there:\n%s", rel, out)
		}
	}
	if !r.units.called("disable tego-gc.timer") {
		t.Errorf("the timer was not disabled: %v", r.units.calls)
	}
	if !strings.Contains(out, "Tego is removed") || strings.Contains(out, "not fully") {
		t.Errorf("the last screen:\n%s", out)
	}
}

// TestUninstallListsAServiceAndItsTimerTogether: before the question, the list names the timer beside the service, with
// the same words; and a timer that names its service in Unit= is paired with it too.
func TestUninstallListsAServiceAndItsTimerTogether(t *testing.T) {
	r := newRig(t)
	write(r.t, r.path(".config/systemd/user/tego-gc.service"), rigGCService)
	write(r.t, r.path(".config/systemd/user/nightly.timer"), "[Unit]\nDescription=mine\n[Timer]\nOnCalendar=daily\nUnit=tego-gc.service\n")
	write(r.t, r.path(".config/systemd/user/other.timer"), "[Timer]\nOnCalendar=weekly\nUnit=backup.service\n")
	r.units.present["nightly.timer"] = true
	r.run("n\n")
	out := r.out.String()
	for _, want := range []string{"remove ~/.config/systemd/user/tego-gc.service (your copy of Tego's example unit)",
		"remove ~/.config/systemd/user/nightly.timer (your timer that starts tego-gc.service)"} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "other.timer") {
		t.Errorf("a timer of the person's that starts something else is listed:\n%s", out)
	}
}

// TestUninstallKeepsTheProgramsForAUnitOfYoursThatRunsThem: a unit file Tego does not own that starts tego is never
// removed, and while it exists the programs stay, whatever the answers; the screen names it and what to do.
func TestUninstallKeepsTheProgramsForAUnitOfYoursThatRunsThem(t *testing.T) {
	r := newRig(t)
	write(r.t, r.path(".config/systemd/user/my-agent.service"), "[Service]\nExecStart=%h/.local/bin/tego run --service mine\n")
	write(r.t, r.path(".config/systemd/user/elsewhere.service"), "[Service]\nExecStart=/usr/local/bin/tego run x\n")
	r.env.yes, r.env.interactive, r.env.stopAgents, r.env.deleteRecords = true, false, true, true
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if !r.exists(".local/bin/tego") || !r.exists(".local/bin/tego-control") || !r.exists(".config/systemd/user/my-agent.service") {
		t.Errorf("the programs or the person's unit were removed:\n%s", out)
	}
	for _, want := range []string{"my-agent.service", "Tego is not fully removed", "tego uninstall"} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "elsewhere.service") {
		t.Errorf("a unit that runs another tego is named:\n%s", out)
	}
}

// TestUninstallSaysWhetherLingerWasLeftOn: Tego's guide asks the person to enable linger for a service; the removal
// never switches it off, says that it is on, and names the command.
func TestUninstallSaysWhetherLingerWasLeftOn(t *testing.T) {
	r := newRig(t)
	r.env.linger = func() (bool, string) { return true, "sudo loginctl disable-linger tego" }
	r.env.yes, r.env.interactive = true, false
	r.run("")
	out := r.out.String()
	if !strings.Contains(out, "Linger is on") || !strings.Contains(out, "sudo loginctl disable-linger tego") {
		t.Errorf("linger is not mentioned:\n%s", out)
	}
	r2 := newRig(t)
	r2.env.linger = func() (bool, string) { return false, "" }
	r2.env.yes, r2.env.interactive = true, false
	r2.run("")
	if strings.Contains(r2.out.String(), "inger") {
		t.Errorf("linger is mentioned while it is off:\n%s", r2.out)
	}
}

// the person's .bashrc as it was before the old `tego start` added its two lines (a blank line, then the line itself).
const bashrcBefore = "# ~/.bashrc: mine\nalias ll='ls -alF'\n\n# a blank line above is mine\nexport EDITOR=vi\n"

func bashrcWithOldLine() string { return bashrcBefore + "\n" + releasedBashrcLine + "\n" }

// TestUninstallLeavesBashrcAsItWasBeforeTegoTouchedIt is issue 129: exactly the lines Tego added go, the file keeps the
// permission bits it has (whatever they are), and the copy it made is named once.
func TestUninstallLeavesBashrcAsItWasBeforeTegoTouchedIt(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	for _, mode := range []os.FileMode{0o644, 0o640, 0o600, 0o664, 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			r := newRig(t)
			write(t, r.path(".bashrc"), bashrcWithOldLine())
			if err := os.Chmod(r.path(".bashrc"), mode); err != nil {
				t.Fatal(err)
			}
			r.env.yes, r.env.interactive = true, false
			if code := r.run(""); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			if got := r.read(".bashrc"); got != bashrcBefore {
				t.Errorf("~/.bashrc is not as it was before Tego:\n%q\nwant\n%q", got, bashrcBefore)
			}
			fi, err := os.Stat(r.path(".bashrc"))
			if err != nil || fi.Mode().Perm() != mode {
				t.Errorf("the mode went from %v to %v (%v)", mode, fi.Mode().Perm(), err)
			}
			if r.read(".bashrc.tego-backup") != bashrcWithOldLine() {
				t.Errorf("the copy is not the file as it was found")
			}
			out := r.out.String()
			if n := strings.Count(out, ".bashrc.tego-backup"); n != 1 {
				t.Errorf("the copy's name is said %d times, want once:\n%s", n, out)
			}
			if wantNote := mode&0o077 == 0; strings.Contains(out, "chmod 644 ~/.bashrc") != wantNote {
				t.Errorf("the owner-only line is said or missing wrongly for mode %v:\n%s", mode, out)
			}
		})
	}
}

// TestUninstallTakesOnlyTheBlankLineThatIsStillDirectlyBefore: a blank line is Tego's only while it is directly before
// the line; one the person has put between stays, and so does a second blank line.
func TestUninstallTakesOnlyTheBlankLineThatIsStillDirectlyBefore(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"directly before":       {"a\n\n" + releasedBashrcLine + "\nb\n", "a\nb\n"},
		"a comment between":     {"a\n\n# mine\n" + releasedBashrcLine + "\nb\n", "a\n\n# mine\nb\n"},
		"two blanks":            {"a\n\n\n" + releasedBashrcLine + "\nb\n", "a\n\nb\n"},
		"no blank before":       {"a\n" + releasedBashrcLine + "\nb\n", "a\nb\n"},
		"first line of a file":  {releasedBashrcLine + "\nb\n", "b\n"},
		"last line, no newline": {"a\n\n" + releasedBashrcLine, "a"},
		"twice":                 {"a\n\n" + releasedBashrcLine + "\nb\n\n" + releasedBashrcLine + "\n", "a\nb\n"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			write(t, r.path(".bashrc"), c.in)
			r.env.yes, r.env.interactive = true, false
			r.run("")
			if got := r.read(".bashrc"); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// TestUninstallRemovesAStartupFileThatHeldOnlyTheLinesTegoAdded: a file the installer made (just its PATH line) goes, as
// if Tego had never touched the folder; a file with anything of the person's in it stays.
func TestUninstallRemovesAStartupFileThatHeldOnlyTheLinesTegoAdded(t *testing.T) {
	r := newRig(t)
	if err := os.Remove(r.path(".local/bin/tego-control")); err != nil {
		t.Fatal(err)
	}
	write(t, r.path(".profile"), installerPathLine+"\n")
	write(t, r.path(".zshrc"), "# mine\n\n"+installerPathLine+"\n")
	r.env.yes, r.env.interactive = true, false
	r.run("")
	if r.exists(".profile") || r.exists(".profile.tego-backup") {
		t.Errorf(".profile held only the installer's line: it should be gone, and so should any copy of it")
	}
	if got := r.read(".zshrc"); got != "# mine\n" {
		t.Errorf(".zshrc = %q", got)
	}
}

// TestUninstallOffersToDeleteTheCopiesItMade: a copy of a start-up file that Tego made earlier is listed with the records,
// kept unless the person says so, and deleted on their word; a file that only looks like one is not touched.
func TestUninstallOffersToDeleteTheCopiesItMade(t *testing.T) {
	r := newRig(t)
	write(t, r.path(".bashrc.tego-backup"), bashrcWithOldLine())
	write(t, r.path(".bashrc.tego-backup-1"), "second\n")
	write(t, r.path(".bashrc.tego-backups"), "mine\n")
	r.env.yes, r.env.interactive = true, false
	r.run("")
	out := r.out.String()
	if !r.exists(".bashrc.tego-backup") || !strings.Contains(out, "Kept:") {
		t.Errorf("--yes alone deleted a copy, or does not say it kept it:\n%s", out)
	}
	r.env.deleteRecords = true
	r.run("")
	if r.exists(".bashrc.tego-backup") || r.exists(".bashrc.tego-backup-1") {
		t.Errorf("the copies are still there after --delete-records")
	}
	if !r.exists(".bashrc.tego-backups") {
		t.Errorf("a file that only looks like a copy was deleted")
	}
}

// TestUninstallLeavesTheGroupOfTheFileItRewrites: the rewrite makes a new file; it must have the group the file had when
// the person is allowed to give it (here the person's own other group, when there is one).
func TestUninstallLeavesTheGroupOfTheFileItRewrites(t *testing.T) {
	groups, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	other := -1
	for _, g := range groups {
		if g != os.Getegid() {
			other = g
		}
	}
	if other < 0 {
		t.Skip("the test user has no second group")
	}
	r := newRig(t)
	write(t, r.path(".bashrc"), bashrcWithOldLine())
	if err := os.Chown(r.path(".bashrc"), -1, other); err != nil {
		t.Skip(err)
	}
	r.env.yes, r.env.interactive = true, false
	r.run("")
	fi, err := os.Stat(r.path(".bashrc"))
	if err != nil {
		t.Fatal(err)
	}
	if s := fi.Sys().(*syscall.Stat_t); int(s.Gid) != other {
		t.Errorf("the group went from %d to %d", other, s.Gid)
	}
}

// TestRemoveAddedLines is the rule itself, on bytes.
func TestRemoveAddedLines(t *testing.T) {
	l := "L"
	for in, want := range map[string]string{
		"":              "",
		"a\n":           "a\n",
		"L\n":           "",
		"\nL\n":         "",
		"a\n\nL\n":      "a\n",
		"a\n\n\nL\n":    "a\n\n",
		"a\nL\nb\n":     "a\nb\n",
		"a\n\nL\nb\n\n": "a\nb\n\n",
		"a\n L\n":       "a\n L\n",
	} {
		if got, _ := removeAddedLines([]byte(in), l); string(got) != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
