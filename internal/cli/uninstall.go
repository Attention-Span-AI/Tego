// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdUninstall) }

// cmdUninstall is `tego uninstall [--yes] [--stop-agents] [--delete-records]` on Linux (and inside the Mac's VM): it
// shows what it will remove, asks once, and removes what Tego put on this machine for this user: the user units
// `tego setup` and `tego dashboard` made (tego-dashboard, tego-gc), the installed tego and tego-control, the lines Tego
// added to the shell's start-up files (each with a backup), and the dashboard's own state. It keeps what is the
// person's: the records (~/.tego: runs, chain, logs) and the saved contracts (~/.config/tego) unless a second,
// separate answer says to delete them (default no), and every service the person set up (tego-agent@<name>) unless a
// third says to stop and remove them (default no). --yes answers only the first question; the other two have their own
// flags, so a script never deletes proof or stops an agent by accident.
//
// A system-wide install (root-owned binaries, /etc/tego, system units) is not touched: the command names what needs
// sudo and prints the exact commands. It reads and removes nothing outside the invoking user's home, runs twice
// without harm, and works when the dashboard or the units are already gone. The Mac's tego command (a shell script
// the installer writes) handles `tego uninstall` itself, on the Mac, before the VM is asked (scripts/install.sh); the
// Windows launcher has its own (cmd/tego-windows).
func cmdUninstall() Command {
	var yes, stopAgents, deleteRecords, everything bool
	return Command{
		Name:    "uninstall",
		Summary: "remove Tego from this machine",
		Usage:   "[--yes] [--stop-agents] [--delete-records] [--everything]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&yes, "yes", false, "do not ask whether to remove Tego (for scripts); your records and agent services stay unless the two flags below say otherwise")
			fs.BoolVar(&stopAgents, "stop-agents", false, "also stop and remove the tego-agent@ services you set up, without asking")
			fs.BoolVar(&deleteRecords, "delete-records", false, "also delete your records (~/.tego), saved contracts (~/.config/tego) and the copies Tego made of your start-up files, without asking: the records are the proof of what your agents did")
			fs.BoolVar(&everything, "everything", false, "remove everything Tego made on this machine: both flags above, and what Tego's own list names (the sample project if you did not change it, empty folders it made, linger as it found it, a project's .tego folder); with --yes for a script")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego uninstall: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if setupHost() == hostWindows {
				message(stderr, "", 0, 0, "tego uninstall: this is Tego's Linux inside Windows; to remove Tego, run tego uninstall from PowerShell or cmd, which removes it and everything in it", codeUsage)
				return identity.ExitUsage
			}
			if refuseUninstall(stderr) {
				return identity.ExitError
			}
			env, err := realUninstallEnv(stdout, stderr)
			if err != nil {
				message(stderr, "", 0, 0, "tego uninstall: "+err.Error(), codeUsage)
				return identity.ExitError
			}
			env.yes, env.stopAgents, env.deleteRecords, env.everything = yes, stopAgents, deleteRecords, everything
			return runUninstall(ctx, env)
		},
	}
}

// refuseUninstall is the governed-agent refusal of tego uninstall: an agent inside a run cannot remove the program
// that governs it, nor the record of what it did. It writes the refusal and reports true unless the caller is outside
// every run.
func refuseUninstall(stderr io.Writer) bool {
	a := selfAnswer()
	if a.Outside() {
		return false
	}
	message(stderr, "", 0, 0, notOutside("uninstall", a, "cannot remove Tego, nor the record of what it did", "Tego was not removed",
		"nothing was removed"), codeGoverned)
	return true
}

// uninstallEnv is everything runUninstall touches, so a test runs it against a folder it made: the home it works in,
// the program it was started from, the user service manager, the answers and the output. Nothing in it is read from
// the process's own environment.
type uninstallEnv struct {
	home string // the invoking user's home: the only folder whose contents this removes, beyond the binaries' own folder
	self string // the running tego's path, links resolved; "" when it cannot be found
	euid int

	in          io.Reader
	out         io.Writer
	errOut      io.Writer
	interactive bool // a person can answer
	color       bool

	yes, stopAgents, deleteRecords bool
	// everything is --everything: stop-agents and delete-records, and the things Tego's list says it created.
	everything bool

	// systemctl runs `systemctl --user args...` and returns its output. A variable so a test has a service manager
	// of its own; nil when there is none to ask.
	systemctl func(ctx context.Context, args ...string) (string, error)
	// pin is the SHA-256 of the tego-control this build was made with (handoff.PinnedSum): the only tego-control this
	// command removes.
	pin func() (string, bool)
	// liveRuns counts the runs still going; an error means it could not tell.
	liveRuns func(ctx context.Context) (int, error)
	// systemPaths are the places a system-wide install puts its files: reported, never touched.
	systemPaths []string
	// linger says whether this account's units keep running with nobody logged in (loginctl enable-linger, which Tego's
	// guide asks the person to run for a service), and the command that turns it off. Nil when it cannot be asked.
	// Tego never changes it.
	linger func() (on bool, offCommand string)
	// lingerOff asks logind to turn this account's linger off, as the person could, with no password prompt and no sudo
	// (an answer of "interactive authentication required" is an error). Nil when it cannot be asked.
	lingerOff func(ctx context.Context) error
}

// stepGroup is the question a step is answered by.
type stepGroup int

const (
	groupTego     stepGroup = iota // what Tego itself put here: asked once
	groupServices                  // the person's own services (tego-agent@...): asked separately
	groupRecords                   // the proof (and the copies Tego made of the person's files): asked separately, default no
	groupPrograms                  // the installed tego and tego-control: asked with groupTego, kept while a unit still runs them
	groupCreated                   // what Tego's list says it made outside its own folders: asked last, default no (--everything)
)

// step is one thing the command removes: what it says before, and what it does.
type step struct {
	group stepGroup
	text  string
	do    func(ctx context.Context) error
	// unit is the systemd unit the step stops or removes ("" for any other step); runsTego says the unit starts one of
	// Tego's installed programs, so those programs must stay while the unit does.
	unit     string
	runsTego bool
	// backup marks a step of the records group that deletes a copy Tego made of one of the person's files.
	backup bool
	// keepWithServices marks a step that removes something a kept service of the person's still uses.
	keepWithServices bool
	// ask is a question of its own for a step the list cannot vouch for or that changes the person's files: asked
	// before the step, default no; with no terminal, or with --yes, the step is skipped and keepNote says what stays.
	ask, keepNote string
}

// uninstallPlan is what the scan found: the steps to run, what stays, and what a system-wide install leaves for the
// person to remove with sudo.
type uninstallPlan struct {
	steps []step
	kept  []string
	notes []string // why something found is left alone
	sudo  []string // exact commands the person types
	// dependents are the person's own unit files that start Tego's installed programs and are not Tego's to remove:
	// while one exists the programs stay.
	dependents []string
	// heldPrograms are the programs a dependent keeps: listed, never removed.
	heldPrograms []string
	// after are the lines a finished step adds to the closing text (a backup it made, a mode it kept).
	after []string
	// list is what Tego's list of created things held when the scan began (nil when there is none or it was unreadable).
	list *createdList
	// left are the things the removal found and kept, each with its reason: the last screen lists them.
	left []string
	// doAll says the person (or --everything) answered yes to the last question, so the steps of groupCreated run.
	doAll bool
	// forgotten are the list entries whose thing is gone: the list drops them, and itself when none is left.
	forgotten []createdThing
	// lingerDone says a step turned linger off, so the closing text does not say it is on; lingerReported says a
	// step already said that it is still on.
	lingerDone, lingerReported bool
	// listStays says the list of created things was written back because something it names is still here.
	listStays bool
	// servicesStay says a service that runs Tego's programs stays (kept, or could not be stopped).
	servicesStay bool
}

func (p *uninstallPlan) appendStep(g stepGroup, text string, do func(ctx context.Context) error) {
	p.steps = append(p.steps, step{group: g, text: text, do: do})
}

// appendUnitStep is a step of the services group that stops or removes one unit.
func (p *uninstallPlan) appendUnitStep(text, unit string, runsTego bool, do func(ctx context.Context) error) {
	p.steps = append(p.steps, step{group: groupServices, text: text, do: do, unit: unit, runsTego: runsTego})
}

func (p *uninstallPlan) hasGroup(g stepGroup) bool {
	for _, s := range p.steps {
		if s.group == g {
			return true
		}
	}
	return false
}

// runUninstall is the in-process body of uninstall.
func runUninstall(ctx context.Context, e *uninstallEnv) int {
	g := newWalk(e.in, e.out, e.color)
	g.col = colTop
	if code, refused := e.refuseStart(g); refused {
		return code
	}
	rd := bufio.NewReader(e.in)
	if e.in == nil {
		rd = bufio.NewReader(strings.NewReader(""))
	}
	if !e.yes && !e.interactive {
		g.bad("tego uninstall asks before it removes anything, so it runs in a terminal")
		g.detail("For a script, run: tego uninstall --yes   (your records and agent services stay unless you add --delete-records or --stop-agents)")
		return identity.ExitUsage
	}

	if e.everything {
		e.stopAgents, e.deleteRecords = true, true
	}
	plan := scanUninstall(ctx, e)
	if len(plan.steps) == 0 && len(plan.sudo) == 0 && len(plan.dependents) == 0 && len(plan.heldPrograms) == 0 {
		g.ok("Nothing of Tego is installed for you here: no program, units or start-up lines to remove.")
		e.reportKept(g, plan)
		e.reportLinger(g, false, plan)
		return identity.ExitOK
	}
	e.showPlan(g, plan)
	// Question 1: the removal itself. Nothing else is asked until this is yes.
	if (plan.hasGroup(groupTego) || plan.hasGroup(groupPrograms)) && !e.yes {
		ok, err := askYesNo(rd, e.out, "Remove what is listed under \"Tego will remove\"?", true)
		if err != nil || !ok {
			g.line("Nothing was changed.")
			return identity.ExitOK
		}
	}
	doServices, doRecords := e.askOptionalGroups(g, rd, plan)
	e.adoptNote()
	done := e.runSteps(ctx, g, rd, plan, doServices, doRecords)
	e.finishList(plan, done.keepPrograms || len(done.heldUnits) > 0)
	g.line("")
	if done.failed > 0 {
		g.bad(fmt.Sprintf("%d step(s) did not finish (marked above); the other steps were done. Run tego uninstall again, or do the marked ones yourself.", done.failed))
	}
	e.closing(g, plan, done.keepPrograms, done.heldUnits, doRecords)
	if done.failed > 0 {
		return identity.ExitError
	}
	return identity.ExitOK
}

// refuseStart refuses an uninstall that cannot start: as root, or with no home folder to work in.
func (e *uninstallEnv) refuseStart(g *walk) (code int, refused bool) {
	if e.euid == 0 {
		g.bad("tego uninstall removes Tego from one account: run it as the user it was installed for, without sudo")
		g.detail("For files only root can remove, run it as that user: it prints the exact sudo commands.")
		return identity.ExitUsage, true
	}
	if e.home == "" || !strings.HasPrefix(e.home, "/") || e.home == "/" {
		g.bad("tego uninstall: your home folder is not known, so nothing was removed")
		return identity.ExitError, true
	}
	return identity.ExitOK, false
}

// showPlan lists what the removal would do, group by group, then what it keeps and what needs sudo.
func (e *uninstallEnv) showPlan(g *walk, plan *uninstallPlan) {
	g.line("")
	g.line("%sRemove Tego from this machine%s", g.bold, g.offEsc)
	if !plan.hasGroup(groupTego) && !plan.hasGroup(groupServices) && !plan.hasGroup(groupPrograms) {
		g.line("")
		g.ok("Tego's program, units and start-up lines are already gone.")
	}
	e.showGroup(g, plan, "Tego will remove", groupTego, groupPrograms)
	if plan.hasGroup(groupPrograms) && plan.servicesRunTego() && !e.stopAgents {
		g.detail("tego and tego-control are removed only together with the services below: a service that stays still runs them, so they stay too.")
	}
	e.showGroup(g, plan, "Services you set up (stopped, disabled and removed only if you say so)", groupServices)
	e.showGroup(g, plan, strings.ToUpper(plan.recordsWords()[:1])+plan.recordsWords()[1:]+" (kept unless you say so)", groupRecords)
	e.showGroup(g, plan, "Everything else Tego made on this machine (kept unless you say so)", groupCreated)
	e.reportKept(g, plan)
	for _, n := range plan.notes {
		g.line("%s%s%s%s", colTop, g.dim, record.Printable(n), g.offEsc)
	}
	if len(plan.dependents) > 0 {
		g.line("")
		g.line("%s%sKept: tego and tego-control. Your own %s start%s them, and a unit must never be left to start a program that is gone.%s",
			colTop, g.dim, joinNames(plan.dependents), pluralWord(len(plan.dependents), "s", ""), g.offEsc)
	}
	if len(plan.sudo) > 0 {
		g.line("")
		g.todo("This needs sudo; Tego does not run it for you. Type each line yourself:")
		for _, c := range plan.sudo {
			g.cmd(c)
		}
	}
	g.line("")
}

// askOptionalGroups decides what beyond Tego itself is removed: the services, the records, and everything else Tego
// made (which it records in plan.doAll). Each is a flag, or a question that defaults to no; with --yes or no terminal
// a group stays and the line says which flag removes it.
func (e *uninstallEnv) askOptionalGroups(g *walk, rd *bufio.Reader, plan *uninstallPlan) (doServices, doRecords bool) {
	if plan.hasGroup(groupServices) {
		switch {
		case e.stopAgents:
			doServices = true
		case e.yes || !e.interactive:
			g.detail("Left running: your agent services. Add --stop-agents to stop and remove them.")
		default:
			ok, err := askYesNo(rd, e.out, "Also stop and remove the services you set up (listed above)? They stop running.", false)
			doServices = err == nil && ok
		}
	}
	if plan.hasGroup(groupRecords) {
		switch {
		case e.deleteRecords:
			doRecords = true
		case e.yes || !e.interactive:
			g.detail("Kept: " + plan.recordsWords() + ". Add --delete-records to delete them.")
		default:
			ok, err := askYesNo(rd, e.out, plan.recordsQuestion(), false)
			doRecords = err == nil && ok
		}
	}
	if plan.hasGroup(groupCreated) {
		switch {
		case e.everything:
			plan.doAll = true
		case e.yes || !e.interactive:
			g.detail("Kept: what Tego made on this machine (listed above). Add --everything to remove it.")
		default:
			ok, err := askYesNo(rd, e.out, "Also remove everything else Tego made on this machine (listed above)? Files you changed are asked about again.", false)
			plan.doAll = err == nil && ok
		}
	}
	return doServices, doRecords
}

// uninstallDone is how the steps ended: how many failed, whether the programs stay, and the units that stay.
type uninstallDone struct {
	failed       int
	keepPrograms bool
	heldUnits    []string
}

// runSteps does the steps the person agreed to, in order, and says each result. A program stays while any unit that
// starts it stays: one the person kept, one that could not be stopped.
func (e *uninstallEnv) runSteps(ctx context.Context, g *walk, rd *bufio.Reader, plan *uninstallPlan, doServices, doRecords bool) uninstallDone {
	d := uninstallDone{keepPrograms: plan.servicesRunTego() && !doServices}
	plan.servicesStay = d.keepPrograms
	for _, s := range plan.steps {
		switch {
		case s.group == groupServices && !doServices:
			d.heldUnits = append(d.heldUnits, s.unit)
			continue
		case s.group == groupRecords && !doRecords:
			continue
		case s.group == groupPrograms && d.keepPrograms:
			continue
		case s.group == groupCreated && !plan.doAll:
			continue
		case s.keepWithServices && d.keepPrograms:
			plan.after = append(plan.after, "Kept: "+strings.TrimPrefix(strings.TrimPrefix(s.text, "remove "), "delete ")+": the services above use it. tego uninstall --stop-agents removes both.")
			continue
		}
		if s.ask != "" {
			if e.yes || !e.interactive {
				plan.left = append(plan.left, s.keepNote)
				continue
			}
			ok, err := askYesNo(rd, e.out, s.ask, false)
			if err != nil || !ok {
				plan.left = append(plan.left, s.keepNote)
				continue
			}
		}
		if err := s.do(ctx); err != nil {
			d.failed++
			g.bad(record.Printable(s.text + ": " + err.Error()))
			if s.runsTego {
				d.keepPrograms = true
				plan.servicesStay = true
				d.heldUnits = append(d.heldUnits, s.unit)
			}
			continue
		}
		g.ok(record.Printable(doneText(s.text)))
	}
	return d
}

// closing says how things stand when the steps are done. It says "removed" only when nothing of Tego still starts or
// runs; otherwise it lists what remains, in plain words, and the one command that finishes the removal.
func (e *uninstallEnv) closing(g *walk, plan *uninstallPlan, keepPrograms bool, heldUnits []string, doRecords bool) {
	held := uniqueSorted(heldUnits)
	var remain []string
	if len(held) > 0 {
		remain = append(remain, "your services "+strings.Join(held, ", ")+" are still set up: they start at login, on their own, or on their timer")
	}
	if keepPrograms {
		remain = append(remain, "~/.local/bin/tego and ~/.local/bin/tego-control: the services above run them")
	}
	if len(plan.heldPrograms) > 0 {
		remain = append(remain, "~/.local/bin/tego and ~/.local/bin/tego-control: your own "+joinNames(plan.dependents)+" start"+pluralWord(len(plan.dependents), "s", "")+" them")
	}
	if len(plan.sudo) > 0 {
		remain = append(remain, "the system-wide install, which needs the sudo commands listed above")
	}
	if len(remain) == 0 {
		switch {
		case plan.doAll && doRecords && len(plan.left) == 0 && !plan.listStays:
			g.ok("Tego is removed. Nothing that Tego made remains on this machine.")
		case len(plan.left) > 0:
			g.ok("Tego is removed. What stays on this machine:")
			for _, l := range plan.left {
				g.detail("  - " + record.Printable(l))
			}
		case doRecords:
			if dirs, _ := plan.recordSteps(); dirs == 0 {
				g.ok("Tego is removed, with the copies it made of your files.")
			} else {
				g.ok("Tego is removed, with your records and contracts.")
			}
		case plan.hasGroup(groupRecords):
			g.ok("Tego is removed. Your records and contracts stay where they were.")
		default:
			g.ok("Tego is removed. Nothing of Tego remains that starts or runs.")
		}
	} else {
		g.todo("Tego is not fully removed. Still here:")
		for _, r := range remain {
			g.detail("  - " + record.Printable(r))
		}
		switch {
		case len(held) > 0 || keepPrograms:
			g.detail("To finish the removal, run: tego uninstall --stop-agents")
		case len(plan.heldPrograms) > 0:
			g.detail("To finish the removal, change or remove " + joinNames(plan.dependents) + " (in ~/.config/systemd/user), then run: tego uninstall")
		}
		if len(plan.sudo) > 0 {
			g.detail("The system-wide part: type the sudo lines listed above.")
		}
		if plan.hasGroup(groupRecords) && !doRecords {
			g.detail("Your records and contracts stay where they were.")
		}
		for _, l := range plan.left {
			g.detail("  - " + record.Printable(l))
		}
	}
	for _, a := range plan.after {
		g.detail(record.Printable(a))
	}
	e.reportLinger(g, len(held) > 0 || keepPrograms, plan)
}

// reportLinger says whether the account's linger was left on, and the command that turns it off. Tego's guide asks the
// person to turn it on for a service, so it is said whatever else is left; Tego never changes it.
func (e *uninstallEnv) reportLinger(g *walk, servicesStay bool, plan *uninstallPlan) {
	if e.linger == nil || plan.lingerDone || plan.lingerReported {
		return
	}
	on, off := e.linger()
	if !on {
		return
	}
	why := "Tego left it on: it keeps any user service running with nobody logged in."
	if servicesStay {
		why = "Tego left it on, since the services above need it."
	}
	g.detail("Linger is on for your account (Tego's guide asks you to turn it on for a service). " + why + " To turn it off: " + off)
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func joinNames(names []string) string {
	if len(names) == 1 {
		return "unit " + names[0]
	}
	return "units " + strings.Join(names, ", ")
}

// servicesRunTego reports whether a unit of the services group starts one of Tego's installed programs.
func (p *uninstallPlan) servicesRunTego() bool {
	for _, s := range p.steps {
		if s.group == groupServices && s.runsTego {
			return true
		}
	}
	return false
}

// recordsWords names what the records group holds, for the one line that says it was kept.
func (p *uninstallPlan) recordsWords() string {
	dirs, backups := p.recordSteps()
	switch {
	case dirs > 0 && backups > 0:
		return "your records, your contracts and the copies Tego made of your files"
	case backups > 0:
		return "the copies Tego made of your files"
	}
	return "your records and contracts"
}

func (p *uninstallPlan) recordsQuestion() string {
	dirs, backups := p.recordSteps()
	switch {
	case dirs > 0 && backups > 0:
		return "Also delete your records, your contracts and the copies of your files listed above? The records are the proof of what your agents did. This cannot be undone."
	case backups > 0:
		return "Also delete the copies of your files that Tego made (listed above)? They are only copies."
	}
	return "Also delete your records and contracts? They are the proof of what your agents did. This cannot be undone."
}

// recordSteps counts the records group's steps that delete a records folder, and those that delete a copy of a file.
func (p *uninstallPlan) recordSteps() (dirs, backups int) {
	for _, s := range p.steps {
		if s.group != groupRecords {
			continue
		}
		if s.backup {
			backups++
		} else {
			dirs++
		}
	}
	return
}

// doneText is a step's text in the past tense of a result line: the steps are written as what they do ("remove X"),
// and a finished line says it is so.
func doneText(s string) string {
	for _, p := range [][2]string{{"stop and remove ", "Stopped and removed "}, {"stop ", "Stopped "}, {"remove ", "Removed "}, {"delete ", "Deleted "}, {"reload ", "Reloaded "}, {"turn ", "Turned "}} {
		if strings.HasPrefix(s, p[0]) {
			return p[1] + strings.TrimPrefix(s, p[0])
		}
	}
	return s
}

func (e *uninstallEnv) showGroup(g *walk, p *uninstallPlan, title string, grps ...stepGroup) {
	first := true
	for _, grp := range grps {
		for _, s := range p.steps {
			if s.group != grp {
				continue
			}
			if first {
				g.line("")
				g.line("%s%s%s", g.bold, title, g.offEsc)
				first = false
			}
			text := s.text
			if grp == groupPrograms && p.servicesRunTego() && !e.stopAgents {
				text += "; they stay if you keep your services"
			}
			g.line("%s  - %s", colTop, record.Printable(text))
		}
	}
}

func (e *uninstallEnv) reportKept(g *walk, p *uninstallPlan) {
	for _, k := range p.kept {
		g.line("")
		g.line("%s%s%s%s", colTop, g.dim, record.Printable(k), g.offEsc)
	}
}

// askYesNo asks question and reads one line: Enter takes the default. An input that ends before an answer is a no.
func askYesNo(rd *bufio.Reader, out io.Writer, question string, def bool) (bool, error) {
	choices := "[y/N]"
	if def {
		choices = "[Y/n]"
	}
	fmt.Fprintf(out, "  ? %s %s ", record.Printable(question), choices)
	line, err := rd.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(out)
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "":
		return def, nil
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// realUninstallEnv is the environment of the real command: this process's own user, home and service manager.
func realUninstallEnv(stdout, stderr io.Writer) (*uninstallEnv, error) {
	if err := uninstallRealGuard(); err != nil {
		return nil, err
	}
	return newRealUninstallEnv(stdout, stderr)
}

// symbolic names of the files and units Tego makes, in one place.
const (
	unitDashboard = "tego-dashboard.service"
	// the transient timer `tego setup` makes (retain_timer.go) is systemd-run --unit=<retentionTimerUnit>: systemd
	// names its two units from that one name, so uninstall derives them from it and cannot drift from the maker.
	unitGCService = retentionTimerUnit + ".service"
	unitGCTimer   = retentionTimerUnit + ".timer"
)
