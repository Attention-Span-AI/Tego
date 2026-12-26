// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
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
			fs.BoolVar(&deleteRecords, "delete-records", false, "also delete your records (~/.tego), saved contracts (~/.config/tego) and the copies Tego made of your start-up files: the records are the proof of what your agents did, so the one question names them and Enter is a no; with --yes nothing is asked")
			fs.BoolVar(&everything, "everything", false, "remove everything Tego made on this machine: both flags above, and what Tego's own list names (the sample project if you did not change it, empty folders it made, linger as it found it, a project's .tego folder); with --yes for a script")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego uninstall: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if why := uninstallElsewhere(setupHost()); why != "" {
				message(stderr, "", 0, 0, "tego uninstall: "+why, codeUsage)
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

// uninstallElsewhere is why tego uninstall removes nothing in Tego's own Linux inside Windows: the Windows command removes
// that Linux as a whole. It is "" everywhere else (a Mac's command has done its part before the VM is asked).
func uninstallElsewhere(h guideHost) string {
	if h != hostWindows {
		return ""
	}
	return "this is Tego's Linux inside Windows; to remove Tego, run tego uninstall from PowerShell or cmd, which removes it and everything in it"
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
	// recordsAt is where the configuration puts the records when that is not in ~/.tego: named, never deleted.
	recordsAt string
	// nix is how the program at self was installed when it is in the Nix store, NotStore otherwise. A store program is
	// removed by the configuration that put it there, never by this command.
	nix nixos.Method

	// systemUserUnitDir is where the NixOS module links its user units (/etc/systemd/user); "" when it is not looked at.
	systemUserUnitDir string

	// runtimeTegos are Tego's own folders under the runtime directories: $XDG_RUNTIME_DIR/tego, a tmpfs folder every run
	// makes its run folder in, and logind's /run/user/<uid>/tego, where the person's checks keep their slots (one folder
	// in a logind session). Each is removed only while it holds nothing, or nothing but those slots, unused.
	runtimeTegos []string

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
	// cgroupRoot is where the cgroup file system is mounted: the processes in a slice are read there. "" means they cannot
	// be looked at, so no slice is stopped.
	cgroupRoot string
	// pin is the SHA-256 of the tego-control this build was made with (handoff.PinnedSum): the only tego-control this
	// command removes.
	pin func() (string, bool)
	// liveRuns counts the runs still going; an error means it could not tell.
	liveRuns func(ctx context.Context) (int, error)
	// systemPaths are the places a system-wide install puts its files: reported, never touched.
	systemPaths []string
	// featureNotes are the lines features say before the question (RegisterUninstallNote); nil for none.
	featureNotes func(ctx context.Context) []string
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
	// nix says the programs are in the Nix store (see uninstallEnv.nix): they stay, and the screen says how Nix removes them.
	nix  nixos.Method
	sudo []string // exact commands the person types
	// declared are the system units a NixOS configuration declares (links into the Nix store): no command removes them,
	// the option that declares each does.
	declared []string
	// declaredUnits are the user units a configuration declares (links into the Nix store): stopped, never removed, and
	// they come back at the next login or switch, so the closing text lists them. managerOwns names the configuration
	// that also writes the person's files, "home-manager" when it does.
	declaredUnits []string
	managerOwns   string
	// dependents are the person's own unit files that start Tego's installed programs and are not Tego's to remove:
	// while one exists the programs stay.
	dependents []string
	// heldPrograms are the programs a dependent keeps: listed, never removed.
	heldPrograms []string
	// after are the lines a finished step adds to the closing text (a backup it made, a mode it kept).
	after []string
	// sampleStays name a sample project the last group would take, each with why it did not go with Tego: said when
	// that group was not asked for.
	sampleStays []string
	// list is what Tego's list of created things held when the scan began (nil when there is none or it was unreadable).
	list *createdList
	// left are the things the removal found and kept, each with its reason: the last screen lists them.
	left []string
	// outside are things of Tego's that no step removes, also not --everything: the last screen of a removal of everything
	// lists them with left.
	outside []string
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
	if code, refused := e.refuseStart(ctx, g); refused {
		return code
	}
	answers := newLineAnswers(e.in)
	if !e.yes && !e.interactive {
		g.bad("tego uninstall asks before it removes anything, so it runs in a terminal")
		g.detail("For a script, run: tego uninstall --yes   (your records and agent services stay unless you add --delete-records or --stop-agents)")
		return identity.ExitUsage
	}

	if e.everything {
		e.stopAgents, e.deleteRecords = true, true
	}
	plan := scanUninstall(ctx, e)
	// A Tego in the Nix store that no step touches still has a removal to name; only a nix run (Unknown) leaves nothing.
	storeProgram := plan.nix != nixos.NotStore && plan.nix != nixos.Unknown
	if len(plan.steps) == 0 && len(plan.sudo) == 0 && len(plan.declared) == 0 && len(plan.dependents) == 0 && len(plan.heldPrograms) == 0 && !storeProgram {
		g.ok("Nothing of Tego is installed for you here: no program, units or start-up lines to remove.")
		e.reportKept(g, plan)
		e.reportLinger(g, false, plan)
		return identity.ExitOK
	}
	e.showPlan(g, plan)
	// Question 1: the removal itself. Nothing else is asked until this is yes. What a flag takes beyond Tego's own files is
	// part of it, and then Enter is a no: records, services and an agent's sessions never go by a key pressed in passing.
	more := e.recordsGo(plan) || e.everything && len(plan.steps) > 0
	if (plan.hasGroup(groupTego) || plan.hasGroup(groupPrograms) || more) && !e.yes {
		ok, err := askYesNo(answers, e.out, e.firstQuestion(plan), !more)
		if err != nil || !ok {
			g.line("Nothing was changed.")
			return identity.ExitOK
		}
	}
	doServices, doRecords := e.askOptionalGroups(g, answers, plan)
	if doRecords && plan.hasGroup(groupRecords) {
		if doServices {
			e.stopAgentUnitsFirst(ctx, g, plan)
		}
		if e.refuseWhileSessionsRun(ctx, g) {
			return identity.ExitError
		}
	}
	e.adoptNote()
	done := e.runSteps(ctx, g, answers, plan, doServices, doRecords)
	e.finishList(plan, done.keepPrograms || done.programsKept || len(done.heldUnits) > 0)
	g.line("")
	switch {
	case done.failed > 0 && done.programsRemoved:
		g.bad(fmt.Sprintf("%d step(s) did not finish (marked above); the other steps were done. Do the marked ones by hand: tego is no longer installed.", done.failed))
	case done.failed > 0:
		g.bad(fmt.Sprintf("%d step(s) did not finish (marked above); the other steps were done. Run tego uninstall again, or do the marked ones yourself.", done.failed))
	}
	e.closing(g, plan, done, doRecords)
	if done.failed > 0 {
		return identity.ExitError
	}
	return identity.ExitOK
}

// refuseStart refuses an uninstall that cannot start: as root, or with no home folder to work in.
func (e *uninstallEnv) refuseStart(ctx context.Context, g *walk) (code int, refused bool) {
	if e.euid == 0 {
		g.bad("tego uninstall removes Tego from one account: run it as the user it was installed for, without sudo")
		g.detail("For files only root can remove, run it as that user: it prints the exact sudo commands.")
		if e.featureNotes != nil { // what a feature keeps for root is named here too: no other removal is root's own
			for _, note := range e.featureNotes(ctx) {
				g.detail(record.Printable(note))
			}
		}
		return identity.ExitUsage, true
	}
	if e.home == "" || !strings.HasPrefix(e.home, "/") || e.home == "/" {
		g.bad("tego uninstall: your home folder is not known, so nothing was removed")
		return identity.ExitError, true
	}
	return identity.ExitOK, false
}

// refuseWhileSessionsRun stops the removal, before it changes anything, when the records are to be deleted and a
// session is still writing them (or the record cannot say). The words name the commands that end the sessions: with
// the program already gone nobody could type them.
func (e *uninstallEnv) refuseWhileSessionsRun(ctx context.Context, g *walk) bool {
	if e.liveRuns == nil {
		g.bad("Nothing was removed: Tego could not check whether a session is running, and the records are not deleted under a running session")
		return true
	}
	n, err := e.liveRuns(ctx)
	switch {
	case err != nil:
		g.bad(fmt.Sprintf("Nothing was removed: Tego could not check whether a session is running (%v)", err))
		g.detail("Run tego session list to see them, end each with tego session stop <run>, then run: tego uninstall")
	case n > 0:
		g.bad(fmt.Sprintf("Nothing was removed: %d session%s %s still running, and the records are not deleted under a running session", n, plural(n), pluralWord(n, "is", "are")))
		g.detail("See them with: tego session list")
		g.detail("End each one with: tego session stop <run>")
		g.detail("Then run: tego uninstall")
	default:
		return false
	}
	return true
}

// stopAgentUnitsFirst stops the agent services the person asked to stop (--stop-agents), before the check for running
// sessions: an agent service's own session is what that check would count, and refusing for it would leave the service
// running although the person said to stop it. Only a stop, so a unit a configuration declares is not disabled; the
// step that follows reports it, and a failure is reported there.
func (e *uninstallEnv) stopAgentUnitsFirst(ctx context.Context, g *walk, plan *uninstallPlan) {
	first := true
	for _, s := range plan.steps {
		if s.group != groupServices || !agentUnit.MatchString(s.unit) {
			continue
		}
		if first {
			g.detail("Stopping your agent services first: a session of theirs would stop the records from being deleted.")
			first = false
		}
		_ = e.stopUnit(ctx, s.unit, false)
	}
}

// recordsGo reports whether a flag deletes the records group (--delete-records, --everything), which no question of its
// own then asks about.
func (e *uninstallEnv) recordsGo(plan *uninstallPlan) bool {
	return e.deleteRecords && plan.hasGroup(groupRecords)
}

// firstQuestion is the question the removal starts with, which names the records when a flag deletes them.
func (e *uninstallEnv) firstQuestion(plan *uninstallPlan) string {
	remove := "Remove what is listed under \"Tego will remove\""
	switch {
	case !e.recordsGo(plan) && e.everything:
		return "Remove everything listed above?"
	case !e.recordsGo(plan):
		return remove + "?"
	case e.everything:
		remove = "Remove everything listed above, " + plan.recordsWords() + " too"
	case !plan.hasGroup(groupTego) && !plan.hasGroup(groupPrograms):
		remove = "Delete " + plan.recordsWords()
	default:
		remove += ", and delete " + plan.recordsWords()
	}
	if folders, _ := plan.recordSteps(); folders == 0 {
		return remove + "?"
	}
	return remove + "? The records are the proof of what your agents did. This cannot be undone."
}

// showPlan lists what the removal would do, group by group, then what it keeps and what needs sudo.
func (e *uninstallEnv) showPlan(g *walk, plan *uninstallPlan) {
	g.line("")
	g.line("%sRemove Tego from this machine%s", g.bold, g.offEsc)
	if plan.nix != nixos.NotStore {
		g.line("")
		g.todo("Tego's programs are in the Nix store, installed by Nix, so Tego does not remove them. To remove them: " + plan.nix.RemoveHow() + ".")
	} else if !plan.hasGroup(groupTego) && !plan.hasGroup(groupServices) && !plan.hasGroup(groupPrograms) {
		g.line("")
		g.ok("Tego's program, units and start-up lines are already gone.")
	}
	e.showGroup(g, plan, "Tego will remove", groupTego, groupPrograms)
	if plan.hasGroup(groupPrograms) && plan.servicesRunTego() && !e.stopAgents {
		g.detail("tego and tego-control are removed only together with the services below: a service that stays still runs them, so they stay too.")
	}
	services, records, created := "stopped, disabled and removed only if you say so", "deleted only if you say so", "removed only if you say so"
	if e.stopAgents {
		services = "stopped, disabled and removed too"
	}
	if e.deleteRecords {
		records = "deleted too, for good"
	}
	if e.everything {
		created = "removed too"
	}
	e.showGroup(g, plan, "Services you set up ("+services+")", groupServices)
	e.showGroup(g, plan, strings.ToUpper(plan.recordsWords()[:1])+plan.recordsWords()[1:]+" ("+records+")", groupRecords)
	e.showGroup(g, plan, "Everything else Tego made on this machine ("+created+")", groupCreated)
	e.reportKept(g, plan)
	for _, n := range plan.notes {
		g.line("%s%s%s%s", colTop, g.dim, record.Printable(n), g.offEsc)
	}
	if len(plan.dependents) > 0 {
		g.line("")
		g.line("%s%sKept: tego and tego-control. Your own %s start%s them, and a unit must never be left to start a program that is gone.%s",
			colTop, g.dim, joinNames(plan.dependents), pluralWord(len(plan.dependents), "s", ""), g.offEsc)
	}
	if len(plan.declared) > 0 {
		g.line("")
		g.todo("Your NixOS configuration declares these units, so no command removes them: remove the option that declares each, then run sudo nixos-rebuild switch.")
		for _, d := range plan.declared {
			g.detail("  - " + record.Printable(d))
		}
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
func (e *uninstallEnv) askOptionalGroups(g *walk, answers *lineAnswers, plan *uninstallPlan) (doServices, doRecords bool) {
	if plan.hasGroup(groupServices) {
		switch {
		case e.stopAgents:
			doServices = true
		case e.yes || !e.interactive:
			g.detail("Left running: your agent services. Add --stop-agents to stop and remove them.")
		default:
			ok, err := askYesNo(answers, e.out, "Also stop and remove the services you set up (listed above)? They stop running.", false)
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
			ok, err := askYesNo(answers, e.out, plan.recordsQuestion(), false)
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
			ok, err := askYesNo(answers, e.out, "Also remove everything else Tego made on this machine (listed above)? Files you changed are asked about again.", false)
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
	// programsKept says a failed step kept the programs, so that "tego uninstall" can be typed again.
	programsKept bool
	// programsRemoved says a program step removed tego: a later failure cannot be finished by typing tego uninstall.
	programsRemoved bool
}

// runSteps does the steps the person agreed to, in order, and says each result. A program stays while any unit that
// starts it stays: one the person kept, one that could not be stopped. The programs are removed last, and only when every
// other step finished: after a failure the person must still be able to type "tego uninstall".
func (e *uninstallEnv) runSteps(ctx context.Context, g *walk, answers *lineAnswers, plan *uninstallPlan, doServices, doRecords bool) uninstallDone {
	d := uninstallDone{keepPrograms: plan.servicesRunTego() && !doServices}
	plan.servicesStay = d.keepPrograms
	// The created things go after the programs: a folder is removed "when it is empty by then".
	type stage int
	const (
		stageOthers stage = iota
		stagePrograms
		stageCreated
	)
	stageOf := func(g stepGroup) stage {
		if g == groupPrograms {
			return stagePrograms
		}
		if g == groupCreated {
			return stageCreated
		}
		return stageOthers
	}
	for ph := stageOthers; ph <= stageCreated; ph++ {
		if ph == stagePrograms && d.failed > 0 {
			d.programsKept = plan.hasGroup(groupPrograms) && !d.keepPrograms
			continue
		}
		for _, s := range plan.steps {
			if stageOf(s.group) == ph {
				e.runStep(ctx, g, answers, plan, &d, s, doServices, doRecords)
			}
		}
	}
	return d
}

// runStep is one step of runSteps.
func (e *uninstallEnv) runStep(ctx context.Context, g *walk, answers *lineAnswers, plan *uninstallPlan, d *uninstallDone, s step, doServices, doRecords bool) {
	switch {
	case s.group == groupServices && !doServices:
		d.heldUnits = append(d.heldUnits, s.unit)
		return
	case s.group == groupRecords && !doRecords:
		return
	case s.group == groupPrograms && d.keepPrograms:
		return
	case s.group == groupCreated && !plan.doAll:
		return
	case s.keepWithServices && d.keepPrograms:
		plan.after = append(plan.after, "Kept: "+strings.TrimPrefix(strings.TrimPrefix(s.text, "remove "), "delete ")+": the services above use it. tego uninstall --stop-agents removes both.")
		return
	}
	if s.ask != "" {
		if e.yes || !e.interactive {
			plan.left = append(plan.left, s.keepNote)
			return
		}
		ok, err := askYesNo(answers, e.out, s.ask, false)
		if err != nil || !ok {
			plan.left = append(plan.left, s.keepNote)
			return
		}
	}
	if err := s.do(ctx); err != nil {
		var kept stepKept
		if errors.As(err, &kept) {
			plan.leftOnce(kept.line)
			return
		}
		var done stepDone
		if errors.As(err, &done) {
			if done.line != "" {
				g.ok(record.Printable(done.line))
			}
			return
		}
		d.failed++
		g.bad(record.Printable(s.text + ": " + err.Error()))
		if s.runsTego {
			d.keepPrograms = true
			plan.servicesStay = true
			d.heldUnits = append(d.heldUnits, s.unit)
		}
		return
	}
	if s.group == groupPrograms {
		d.programsRemoved = true
	}
	g.ok(record.Printable(doneText(s.text)))
}

// closing says how things stand when the steps are done. It says "removed" only when nothing of Tego still starts or
// runs; otherwise it lists what remains, in plain words, and the one command that finishes the removal.
func (e *uninstallEnv) closing(g *walk, plan *uninstallPlan, done uninstallDone, doRecords bool) {
	keepPrograms := done.keepPrograms
	held := uniqueSorted(done.heldUnits)
	var remain []string
	if done.failed > 0 {
		remain = append(remain, "the steps marked above that did not finish")
	}
	if done.programsKept {
		remain = append(remain, e.programNames()+": kept so that you can run tego uninstall again")
	}
	if len(held) > 0 {
		remain = append(remain, "your services "+strings.Join(held, ", ")+" are still set up: they start at login, on their own, or on their timer")
	}
	if plan.nix == nixos.NotStore {
		if keepPrograms {
			remain = append(remain, e.programNames()+": the services above run them")
		}
		if len(plan.heldPrograms) > 0 {
			remain = append(remain, e.programNames()+": your own "+joinNames(plan.dependents)+" start"+pluralWord(len(plan.dependents), "s", "")+" them")
		}
	}
	remain = append(remain, plan.declaredUnits...)
	if plan.nix != nixos.NotStore {
		remain = append(remain, "tego and tego-control in the Nix store: "+plan.nix.RemoveHow())
	}
	if len(plan.declared) > 0 {
		remain = append(remain, "units your NixOS configuration declares: remove their options and run sudo nixos-rebuild switch")
	}
	if len(plan.sudo) > 0 {
		remain = append(remain, "the system-wide install, which needs the sudo commands listed above")
	}
	if plan.doAll && doRecords {
		plan.left = append(plan.left, plan.outside...)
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
		case done.failed > 0 && done.programsRemoved:
			g.detail("To finish the removal, remove the marked items by hand, as the marked lines say.")
		case done.failed > 0:
			g.detail("To finish the removal, fix what the marked lines say, then run: tego uninstall")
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
	if plan.managerOwns != "" {
		g.detail(plan.managerOwns + " writes again what it declares (the units, and the contract files it wrote in ~/.config/tego/agents) at its next activation: " +
			"home-manager switch, or the NixOS rebuild where home-manager is a module of your NixOS configuration. It stays until programs.tego is removed from your configuration.")
	}
	after := plan.after
	if !plan.doAll {
		after = append(plan.sampleStays, after...)
	}
	for _, a := range after {
		g.detail(record.Printable(a))
	}
	e.reportLinger(g, len(held) > 0 || keepPrograms, plan)
}

// reportLinger says, in one sentence, that the account's linger is on and was left on, when it cannot be known that Tego
// turned it on: the installer found it off, but the guide only prints the line for the person to type, and a person may have
// run it, or an administrator. Where the installer found it already on it says nothing, and where Tego turned it on itself
// the removal turns it off (planLinger) and says that. A removal never switches off a setting the person had.
func (e *uninstallEnv) reportLinger(g *walk, servicesStay bool, plan *uninstallPlan) {
	if e.linger == nil || plan.lingerDone || plan.lingerReported {
		return
	}
	if f := plan.listLinger(); f != nil && f.Linger == "on" {
		return // it was on before Tego: the person's own, and nothing of Tego's to mention
	}
	on, off := e.linger()
	if !on {
		return
	}
	why := "Tego left it as it is: it keeps any user service running with nobody logged in."
	if servicesStay {
		why = "Tego left it on, since the services above need it."
	}
	g.detail("Linger is on for your account, and Tego cannot tell whether it turned it on or you did, so it did not turn it off. " + why + " To turn it off: " + off)
}

// listLinger is the linger-found entry of the list the removal read, nil when there is none.
func (p *uninstallPlan) listLinger() *createdThing {
	if p.list == nil {
		return nil
	}
	if f := p.list.of(createdLingerAt); len(f) > 0 {
		return &f[0]
	}
	return nil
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
	s = strings.ReplaceAll(s, whenEmpty, "")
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
