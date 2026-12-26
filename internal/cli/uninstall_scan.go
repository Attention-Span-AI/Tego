// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/handoff"
	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// installerPathLine, installerGuardedPathLine and installerFishLine are the lines scripts/install.sh adds to a shell's
// start-up file: the exact text, so only those lines are ever removed. The guarded line adds the folder only when it is
// not on the PATH already, so a session that reads the file twice (a graphical login) does not list it twice; the
// unguarded one is what a Mac install and an older Linux install wrote.
const (
	installerPathLine        = `export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer`
	installerGuardedPathLine = `case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac # added by the Tego installer`
	installerFishLine        = `fish_add_path "$HOME/.local/bin" # added by the Tego installer`
)

var (
	agentUnit   = regexp.MustCompile(`^tego-agent@[A-Za-z0-9_.:\\-]+\.service$`)
	restartUnit = regexp.MustCompile(`^tego-agent-restart@[A-Za-z0-9_.:\\-]+\.(timer|service)$`)
)

// exampleUnits are the unit files Tego's examples/systemd folder ships, and the Description line each begins with: a
// copy a person made in ~/.config/systemd/user is theirs, and is removed (with their say-so) only while it still reads
// as Tego's.
var exampleUnits = map[string]string{
	"tego-agent@.service":         "Description=Tego agent ",
	"tego-agent-restart@.service": "Description=Planned restart of Tego agent ",
	"tego-agent-restart@.timer":   "Description=Daily planned restart of Tego agent ",
	unitGCService:                 "Description=Tego retention pass",
	unitGCTimer:                   "Description=Daily Tego retention pass",
}

// guideDropIns are the drop-in files Tego's own guide (docs/user/run-as-a-service.md) tells the person to create beside
// a copied example unit, and the exact text it tells them to put in each: <unit>.d/<file>. Only these, byte for byte,
// are removed; any other file in such a folder is the person's.
var guideDropIns = map[string]map[string]string{
	"tego-agent@.service": {"10-delegate.conf": "[Service]\nDelegate=yes\n"},
}

// scanUninstall looks at what is here and says what removing it would do. It changes nothing.
func scanUninstall(ctx context.Context, e *uninstallEnv) *uninstallPlan {
	p := &uninstallPlan{}
	e.scanUnits(ctx, p)
	e.scanShellLines(p)
	e.scanBackups(p)
	e.scanState(p)
	e.scanRuntimeFolder(p)
	e.scanRecords(ctx, p)
	e.scanPrograms(p)
	e.scanSystem(p)
	e.scanCreated(ctx, p)
	return p
}

// tilde is a path as it is printed: ~ for the home, and every control character of a name read from disk written as an escape
// (record.Printable), so no name can move the cursor or forge a line on the screen.
func (e *uninstallEnv) tilde(path string) string { return record.Printable(tildeHome(path, e.home)) }

// ---- user units ------------------------------------------------------------------------------------------------

// unitNames is every unit whose name starts tego- that the user manager knows, loaded or only on disk.
func (e *uninstallEnv) unitNames(ctx context.Context) (map[string]bool, error) {
	if e.systemctl == nil {
		return nil, errors.New("systemctl is not available")
	}
	names := map[string]bool{}
	var firstErr error
	got := false
	for _, argv := range [][]string{
		{"list-units", "--all", "--plain", "--no-legend", "--no-pager", "tego-*"},
		{"list-unit-files", "--plain", "--no-legend", "--no-pager", "tego-*"},
	} {
		out, err := e.systemctl(ctx, argv...)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		got = true
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			for len(f) > 0 && (f[0] == "●" || f[0] == "*" || f[0] == "×" || f[0] == "○") {
				f = f[1:]
			}
			if len(f) > 0 {
				names[f[0]] = true
			}
		}
	}
	if !got {
		return nil, firstErr
	}
	return names, nil
}

func (e *uninstallEnv) userUnitFile(name string) string {
	return filepath.Join(e.home, ".config", "systemd", "user", name)
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// isTemplateUnit reports whether name is a template (tego-agent@.service): it names no instance, so it cannot run.
func isTemplateUnit(name string) bool {
	i := strings.IndexByte(name, '@')
	return i >= 0 && strings.HasPrefix(name[i+1:], ".")
}

// stopUnit stops name and clears a failed state; a unit that is already gone is not an error. It never stops a
// template: no caller asks it to, and systemd would refuse.
func (e *uninstallEnv) stopUnit(ctx context.Context, name string, disable bool) error {
	if isTemplateUnit(name) {
		return fmt.Errorf("%s is a template, not a running unit", name)
	}
	gone := func(out string, err error) bool {
		t := strings.ToLower(out)
		return err == nil || strings.Contains(t, "not loaded") || strings.Contains(t, "not found") || strings.Contains(t, "does not exist")
	}
	if out, err := e.systemctl(ctx, "stop", name); !gone(out, err) {
		return fmt.Errorf("systemctl --user stop %s: %v: %s", name, err, strings.TrimSpace(out))
	}
	if disable {
		if out, err := e.systemctl(ctx, "disable", name); !gone(out, err) && !strings.Contains(strings.ToLower(out), "no installation config") {
			return fmt.Errorf("systemctl --user disable %s: %v: %s", name, err, strings.TrimSpace(out))
		}
	}
	_, _ = e.systemctl(ctx, "reset-failed", name)
	if strings.HasSuffix(name, ".timer") {
		// a timer that runs Persistent=true leaves systemd's own stamp of its last run; the timer is gone, so is the stamp
		_ = removeIfPresent(filepath.Join(e.home, ".local", "share", "systemd", "timers", "stamp-"+name))
	}
	return nil
}

// homeManagerName and nixosName are how the screen names the configuration that declares a unit.
const (
	homeManagerName = "home-manager"
	nixosName       = "NixOS"
)

// declaredUserUnit says which configuration declares the user unit name, "" when none does: its unit file, the link that
// enables it or its drop-in folder is a link into the Nix store, in the folder home-manager writes (~/.config/systemd/user)
// or the one the NixOS module writes (/etc/systemd/user). Such a link is generated: removing or disabling it is undone at the next
// activation or switch, so the unit is only stopped. home-manager links each file straight into the store, so in the
// home only a link whose own target is in the store counts: one the person made to /etc/systemd/user is theirs. The
// system folder is a chain of links (/etc/static) and is followed to its end.
func (e *uninstallEnv) declaredUserUnit(name string) string {
	for _, d := range []struct {
		dir, who string
		target   func(string) (string, error)
	}{
		{filepath.Join(e.home, ".config", "systemd", "user"), homeManagerName, os.Readlink},
		{e.systemUserUnitDir, nixosName, filepath.EvalSymlinks},
	} {
		if d.dir == "" {
			continue
		}
		// An instance the NixOS module enables has no file of its own: its settings are a drop-in folder, and the
		// link in default.target.wants leads nowhere, systemd making the instance from the template.
		for _, f := range []string{name, filepath.Join("default.target.wants", name), name + ".d"} {
			if target, err := d.target(filepath.Join(d.dir, f)); err == nil && filepath.IsAbs(target) && nixos.InStore(target) {
				return d.who
			}
		}
	}
	return ""
}

// appendDeclaredStop is a step that stops a unit a configuration declares, and never disables or removes it. what is the
// step's own words; until finishes "it comes back at your next login or switch until ...".
func (p *uninstallPlan) appendDeclaredStop(g stepGroup, what, unit, who, until string, runsTego bool, e *uninstallEnv) {
	note := "declared by your " + who + " configuration; it comes back at your next login or switch until " + until
	p.steps = append(p.steps, step{group: g, text: what + ", " + note, unit: unit, runsTego: runsTego,
		do: func(ctx context.Context) error { return e.stopUnit(ctx, unit, false) }})
	p.declaredUnits = append(p.declaredUnits, strings.TrimSuffix(unit, ".service")+": "+note)
	if who == homeManagerName {
		p.managerOwns = homeManagerName
	}
}

// programNames is where the installed programs are, as the screen names them: the folder of the running tego.
func (e *uninstallEnv) programNames() string {
	if e.self == "" {
		return "tego and tego-control"
	}
	return e.tilde(e.self) + " and " + e.tilde(filepath.Join(filepath.Dir(e.self), "tego-control"))
}

func (e *uninstallEnv) scanUnits(ctx context.Context, p *uninstallPlan) {
	e.scanOwnUnitsThatRunTego(p)
	names, err := e.unitNames(ctx)
	if err != nil {
		p.notes = append(p.notes, "Could not ask your user service manager ("+oneLine(err.Error())+"), so units were not checked. If Tego's dashboard is running: systemctl --user stop tego-dashboard")
		return
	}
	// What Tego itself started: the dashboard, and the retention timer (transient, so it leaves with a stop).
	for _, u := range []struct{ name, what string }{
		{unitGCTimer, "stop Tego's daily clean-up timer (tego-gc.timer)"},
		{unitGCService, "stop Tego's clean-up job (tego-gc.service)"},
		{unitDashboard, "stop the dashboard (tego-dashboard)"},
	} {
		if !names[u.name] {
			continue
		}
		name := u.name
		if who := e.declaredUserUnit(name); who != "" {
			p.appendDeclaredStop(groupTego, u.what, name, who, "programs.tego.dashboard.enable is removed", false, e)
			continue
		}
		if fileExists(e.userUnitFile(name)) {
			continue // a copy the person put in ~/.config/systemd/user is theirs: below
		}
		p.appendStep(groupTego, u.what, func(ctx context.Context) error { return e.stopUnit(ctx, name, false) })
	}
	// What the person set up: agent services, their planned restarts, and the example unit files they copied.
	var timers, instances []string
	for n := range names {
		switch {
		case restartUnit.MatchString(n):
			timers = append(timers, n)
		case agentUnit.MatchString(n):
			instances = append(instances, n)
		}
	}
	sort.Strings(timers)
	sort.Strings(instances)
	reload := false
	for _, n := range timers {
		name := n
		p.appendUnitStep("stop and remove "+name+" (the planned restart of one of your agent services)", name, false,
			func(ctx context.Context) error { return e.stopUnit(ctx, name, true) })
	}
	for _, n := range instances {
		name := n
		if who := e.declaredUserUnit(name); who != "" {
			option := "programs.tego.agents.instances"
			if who == homeManagerName {
				option = "programs.tego.agents"
			}
			p.appendDeclaredStop(groupServices, "stop "+strings.TrimSuffix(name, ".service")+" (an agent service of yours)", name, who, option+" no longer lists it", true, e)
			continue
		}
		p.appendUnitStep("stop and remove "+strings.TrimSuffix(name, ".service")+" (an agent service of yours)", name, true,
			func(ctx context.Context) error { return e.stopUnit(ctx, name, true) })
	}
	files := e.exampleCopies()
	for _, n := range files {
		path := e.userUnitFile(n.name)
		name := n.name
		// A copy of a template is a file: the instances of it that run are stopped above, each by its full name, and
		// the template itself is never stopped (systemd refuses a name with no instance).
		if names[name] && !isTemplateUnit(name) {
			p.appendUnitStep("stop and remove "+name+" ("+n.why+")", name, n.runsTego, func(ctx context.Context) error {
				return e.stopUnit(ctx, name, true)
			})
		}
		p.appendUnitStep("remove "+e.tilde(path)+" ("+n.why+")", name, n.runsTego, func(context.Context) error {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
		reload = true
	}
	var dropIns []string
	for n := range exampleUnits {
		dropIns = append(dropIns, n)
	}
	sort.Strings(dropIns)
	for _, n := range dropIns {
		if e.scanDropInDir(p, n) {
			reload = true
		}
	}
	if reload || len(instances) > 0 || len(timers) > 0 {
		p.appendStep(groupServices, "reload your user service manager", func(ctx context.Context) error {
			_, err := e.systemctl(ctx, "daemon-reload")
			return err
		})
	}
	e.scanSlices(ctx, p) // last: its step runs after the services above have been stopped
}

// exampleCopy is a unit file in ~/.config/systemd/user that goes with the person's services: a copy of one of Tego's
// example units, or a timer that starts one (a service and its timer are one thing: found together, listed together,
// removed together, whatever the person wrote in the timer's own description).
type exampleCopy struct {
	name     string
	why      string
	runsTego bool // starts one of Tego's programs
}

// exampleCopies finds them, sorted by name. A timer counts when it is a copy of the example timer, or when the unit it
// starts (its Unit= line, else the service of its own name) is a copy of an example service of Tego's.
func (e *uninstallEnv) exampleCopies() []exampleCopy {
	var out []exampleCopy
	have := map[string]bool{}
	var names []string
	for n := range exampleUnits {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if e.copyOfExample(n, e.userUnitFile(n)) {
			out = append(out, exampleCopy{n, "your copy of Tego's example unit", !strings.HasPrefix(n, "tego-agent-restart@")})
			have[n] = true
		}
	}
	ents, _ := os.ReadDir(filepath.Join(e.home, ".config", "systemd", "user"))
	for _, d := range ents {
		n := d.Name()
		if have[n] || !strings.HasSuffix(n, ".timer") || !d.Type().IsRegular() {
			continue
		}
		target := e.timerTarget(n)
		if !have[target] {
			continue
		}
		out = append(out, exampleCopy{n, "your timer that starts " + target, !strings.HasPrefix(target, "tego-agent-restart@")})
		have[n] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// timerTarget is the unit a timer file starts: its Unit= line, else the service of the timer's own name.
func (e *uninstallEnv) timerTarget(name string) string {
	if b, err := os.ReadFile(e.userUnitFile(name)); err == nil && len(b) <= 64<<10 {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Unit="); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return strings.TrimSuffix(name, ".timer") + ".service"
}

// scanOwnUnitsThatRunTego names the unit files in ~/.config/systemd/user that are not Tego's examples but start Tego's
// installed programs (ExecStart=%h/.local/bin/tego ...): the person's own. They are never removed here, so while one
// exists the programs they start stay, and the closing lines name them.
func (e *uninstallEnv) scanOwnUnitsThatRunTego(p *uninstallPlan) {
	dir := filepath.Join(e.home, ".config", "systemd", "user")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, d := range ents {
		n := d.Name()
		if !strings.HasSuffix(n, ".service") || !d.Type().IsRegular() {
			continue
		}
		if _, ours := exampleUnits[n]; ours && e.copyOfExample(n, filepath.Join(dir, n)) {
			continue
		}
		if e.unitFileRunsTego(filepath.Join(dir, n)) {
			p.dependents = append(p.dependents, n)
		}
	}
}

// unitFileRunsTego reports whether an Exec line of the unit file starts this user's installed tego or tego-control: by
// the path of ~/.local/bin (%h, $HOME, ~ or the home itself), or by the bare name, which that folder answers.
func (e *uninstallEnv) unitFileRunsTego(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 64<<10 {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || !strings.HasPrefix(key, "Exec") {
			continue
		}
		val = strings.TrimLeft(strings.TrimSpace(val), "@-:+!|")
		f := strings.Fields(val)
		if len(f) == 0 {
			continue
		}
		prog := f[0]
		for _, r := range [][2]string{{"%h", e.home}, {"${HOME}", e.home}, {"$HOME", e.home}} {
			prog = strings.ReplaceAll(prog, r[0], r[1])
		}
		if rest, ok := strings.CutPrefix(prog, "~/"); ok {
			prog = filepath.Join(e.home, rest)
		}
		base := filepath.Base(prog)
		if base != "tego" && base != "tego-control" {
			continue
		}
		if !strings.Contains(prog, "/") || filepath.Clean(prog) == filepath.Join(e.home, ".local", "bin", base) {
			return true
		}
	}
	return false
}

// scanDropInDir plans the removal of the drop-in folder <unit>.d that the guide has the person make beside a copy of an
// example unit: the files the guide names (with the text it gives), then the folder if that leaves it empty. Anything
// else in the folder is left, and named. It reports whether it planned a removal.
func (e *uninstallEnv) scanDropInDir(p *uninstallPlan, unit string) bool {
	dir := e.userUnitFile(unit + ".d")
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return false // absent, or a link or file the person put there: not ours to touch
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		p.notes = append(p.notes, "Could not read "+e.tilde(dir)+" ("+oneLine(err.Error())+"), so it was left.")
		return false
	}
	var ours []string
	var left []string
	for _, en := range entries {
		path := filepath.Join(dir, en.Name())
		want, named := guideDropIns[unit][en.Name()]
		if named && en.Type().IsRegular() {
			if b, err := os.ReadFile(path); err == nil && string(b) == want {
				ours = append(ours, path)
				continue
			}
		}
		left = append(left, e.tilde(path))
	}
	for _, l := range left {
		p.notes = append(p.notes, "Left "+l+": Tego's guide did not tell you to create it, so it is yours.")
	}
	if len(ours) == 0 {
		return false
	}
	what := "remove " + e.tilde(dir) + " (the drop-in folder from Tego's service guide)"
	if len(left) > 0 {
		what = "remove " + strings.Join(tildes(e, ours), ", ") + " (the drop-in from Tego's service guide; the folder stays, it holds other files)"
	}
	p.appendStep(groupServices, what, func(context.Context) error {
		for _, f := range ours {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		// os.Remove refuses a folder that still holds anything: that is the check that it is empty.
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && !fileExistsNonEmpty(dir) {
			return err
		}
		return nil
	})
	return true
}

func tildes(e *uninstallEnv, paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = e.tilde(p)
	}
	return out
}

// fileExistsNonEmpty reports whether dir is a folder that still holds something (left behind on purpose).
func fileExistsNonEmpty(dir string) bool {
	en, err := os.ReadDir(dir)
	return err == nil && len(en) > 0
}

// copyOfExample reports whether path is a regular file that still begins as the example unit name does.
func (e *uninstallEnv) copyOfExample(name, path string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, exampleUnits[name]) {
			return true
		}
	}
	return false
}

// ---- shell start-up lines ---------------------------------------------------------------------------------------

type shellLine struct {
	rel, line string
	pathLine  bool // the installer's PATH line: kept while ~/.local/bin holds anything else
	fish      bool // a file of Tego's own: removed when nothing else is in it
	why       string
}

func (e *uninstallEnv) scanShellLines(p *uninstallPlan) {
	targets := []shellLine{
		{rel: ".bashrc", line: oldBashrcLine, why: "the line an older `tego start` added to load your saved agent sign-ins"},
		{rel: ".zshrc", line: installerPathLine, pathLine: true},
		{rel: ".zshrc", line: installerGuardedPathLine, pathLine: true},
		{rel: ".bash_profile", line: installerPathLine, pathLine: true},
		{rel: ".bash_profile", line: installerGuardedPathLine, pathLine: true},
		{rel: ".bash_login", line: installerPathLine, pathLine: true},
		{rel: ".bash_login", line: installerGuardedPathLine, pathLine: true},
		{rel: ".profile", line: installerPathLine, pathLine: true},
		{rel: ".profile", line: installerGuardedPathLine, pathLine: true},
		{rel: ".config/fish/conf.d/tego.fish", line: installerFishLine, pathLine: true, fish: true},
	}
	others := e.otherLocalBinEntries()
	for _, t := range targets {
		rcHome, rcRel, ok := e.resolveRC(t.rel)
		if !ok {
			continue
		}
		data, err := readGuideData(rcHome, rcRel, false)
		if err != nil || !hasLine(data, t.line) {
			continue
		}
		if t.pathLine && others > 0 {
			in := e.tilde(filepath.Join(e.home, t.rel))
			p.notes = append(p.notes, fmt.Sprintf("Left the PATH line in %s: ~/.local/bin still holds %d other file(s) that may need it.", in, others))
			p.outside = append(p.outside, fmt.Sprintf("the PATH line in %s: ~/.local/bin holds %d other file%s that may need it", in, others, plural(others)))
			continue
		}
		what := "the line the installer added to " + e.tilde(filepath.Join(e.home, t.rel))
		if t.why != "" {
			what = t.why + " in " + e.tilde(filepath.Join(e.home, t.rel))
		}
		t := t
		shown := e.tilde(filepath.Join(e.home, t.rel))
		p.appendStep(groupTego, "remove "+what+" (only what Tego added: that line and the blank line before it; a copy of the file is kept beside it)", func(context.Context) error {
			res, err := editShellFile(rcHome, rcRel, t.line, t.fish)
			if err != nil {
				return err
			}
			if res.Backup != "" {
				full := filepath.Join(rcHome, res.Backup)
				switch {
				case p.doAll && underHome(e.home, full) && removeIfPresent(full) == nil:
					// --everything: the copy this very run made goes with the rest; the file is as it was before Tego
					res.Backup, res.CopyRemoved = "", true
				case underHome(e.home, full) && fileExists(filepath.Join(e.home, createdRel)):
					// only into a list that is already there: a removal does not start one
					recordBackup(e.home, full)
				}
			}
			p.noteShellEdit(e, shown, rcHome, t.rel == oldLineFile, res)
			return nil
		})
	}
}

// resolveRC is the folder and name a start-up file really lives under (resolveStartupFile).
func (e *uninstallEnv) resolveRC(rel string) (home, name string, ok bool) {
	return resolveStartupFile(e.home, rel)
}

// otherLocalBinEntries counts what else is in ~/.local/bin besides Tego's two programs and, with --everything, the links
// into the Node.js that goes with it: one that holds packages of the person's is asked about later and may stay.
func (e *uninstallEnv) otherLocalBinEntries() int {
	bin, node := filepath.Join(e.home, localBin), filepath.Join(e.home, nodeDirRel)
	ents, err := os.ReadDir(bin)
	if err != nil {
		return 0
	}
	_, theirs := nodePackages(node)
	nodeGoes := e.everything && len(theirs) == 0
	n := 0
	for _, d := range ents {
		if d.Name() == "tego" || d.Name() == "tego-control" || strings.HasPrefix(d.Name(), ".tego") ||
			nodeGoes && linksInto(filepath.Join(bin, d.Name()), node) {
			continue
		}
		n++
	}
	return n
}

func hasLine(data []byte, line string) bool {
	for _, l := range strings.Split(string(data), "\n") {
		if l == line {
			return true
		}
	}
	return false
}

// removeAddedLines takes out of data exactly what Tego added: each line equal to line, and the blank line Tego put
// before it (`tego start` wrote "\n"+line+"\n", and the installer writes the same), but only when that blank line is
// still the line directly before it. Every other byte stays, so the file is what it would be had Tego never added
// anything, as far as that can be known. n counts the lines it took out.
func removeAddedLines(data []byte, line string) (out []byte, n int) {
	lines := strings.Split(string(data), "\n")
	drop := make([]bool, len(lines))
	for i, l := range lines {
		if l != line {
			continue
		}
		drop[i] = true
		n++
		if i > 0 && lines[i-1] == "" && !drop[i-1] {
			drop[i-1] = true
		}
	}
	if n == 0 {
		return data, 0
	}
	kept := make([]string, 0, len(lines))
	for i, l := range lines {
		if !drop[i] {
			kept = append(kept, l)
		}
	}
	return []byte(strings.Join(kept, "\n")), n
}

// shellEdit is what editShellFile did to one start-up file.
type shellEdit struct {
	Backup string      // the copy made beside the file, relative to its folder; "" when none was needed
	Mode   os.FileMode // the permission bits the file had when it was found, and still has
	Gone   bool        // the file held only what Tego added, and was removed
	// CopyRemoved says the copy this edit made was removed again (tego uninstall --everything).
	CopyRemoved bool
}

// editShellFile removes what Tego added to a start-up file (removeAddedLines), after a copy of the file beside it. The
// file keeps the permission bits and the group it was found with: a rewrite never narrows or widens them. A file that
// held nothing but Tego's own lines (one the installer made, or the fish file of Tego's own) is removed instead.
func editShellFile(home, rel, line string, removeIfEmpty bool) (shellEdit, error) {
	var res shellEdit
	data, err := readGuideData(home, rel, false)
	if errors.Is(err, os.ErrNotExist) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	if !hasLine(data, line) {
		return res, nil
	}
	full := filepath.Join(home, rel)
	st, err := os.Stat(full)
	if err != nil {
		return res, err
	}
	mode := st.Mode().Perm()
	res.Mode = mode
	out, _ := removeAddedLines(data, line)
	onlyOurs := len(out) == 0
	if !onlyOurs {
		backup := rel + ".tego-backup"
		for i := 1; fileExists(filepath.Join(home, backup)); i++ {
			backup = fmt.Sprintf("%s.tego-backup-%d", rel, i)
		}
		bf, err := publishGuideFile(home, backup, data, mode)
		if err != nil {
			return res, fmt.Errorf("could not write the backup, so %s is unchanged: %w", full, err)
		}
		_ = bf.Close()
		res.Backup = backup
	}
	if onlyOurs || (removeIfEmpty && strings.TrimSpace(string(out)) == "") {
		res.Gone = true
		return res, os.Remove(full)
	}
	if err := replaceGuideFile(home, rel, out, mode); err != nil {
		return res, err
	}
	keepGroup(full, st)
	return res, nil
}

// noteShellEdit adds to the closing text what an edit of a start-up file left: the name of the copy it made (said here
// once), and, for ~/.bashrc, that its mode was kept as found.
func (p *uninstallPlan) noteShellEdit(e *uninstallEnv, shown, folder string, isBashrc bool, res shellEdit) {
	switch {
	case res.Gone:
		p.after = append(p.after, shown+" held only what Tego added, so it is removed.")
	case res.CopyRemoved:
		p.after = append(p.after, shown+" is as it was before Tego added to it.")
	case res.Backup != "":
		p.after = append(p.after, shown+" is as it was before Tego added to it. Your file as it was is in "+e.tilde(filepath.Join(folder, res.Backup))+": delete it when you no longer need it.")
	}
	if isBashrc && !res.Gone && res.Mode&0o077 == 0 {
		p.after = append(p.after, shown+" is readable only by you (mode "+fmt.Sprintf("%o", res.Mode)+"): an earlier Tego candidate made it so, and Tego keeps the mode it finds. The usual setting is: chmod 644 "+shown)
	}
}

// scanBackups lists the copies of the person's start-up files that Tego made earlier (FILE.tego-backup, FILE.tego-backup-N,
// by `tego start`, the installer or an earlier removal), so the records question can offer to delete them.
func (e *uninstallEnv) scanBackups(p *uninstallPlan) {
	var found []string
	for _, rel := range []string{".bashrc", ".zshrc", ".bash_profile", ".bash_login", ".profile", ".config/fish/conf.d/tego.fish"} {
		dir, base := filepath.Split(filepath.Join(e.home, rel))
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, d := range ents {
			n := d.Name()
			if !d.Type().IsRegular() || !strings.HasPrefix(n, base+".tego-backup") || !backupSuffix.MatchString(strings.TrimPrefix(n, base)) {
				continue
			}
			if st, err := d.Info(); err != nil {
				continue
			} else if uid, ok := ownerOf(st); ok && uid != e.euid {
				continue
			}
			found = append(found, filepath.Join(dir, n))
		}
	}
	sort.Strings(found)
	for _, f := range found {
		f := f
		p.steps = append(p.steps, step{group: groupRecords, backup: true,
			text: "delete " + e.tilde(f) + " (the copy of your file that Tego made before it changed it)",
			do: func(context.Context) error {
				// a copy the list vouches for is removed only while it is as Tego made it
				for _, t := range e.listedBackups() {
					if t.Path == f && t.Digest != "" && fileDigest(f) != t.Digest {
						p.left = append(p.left, e.tilde(f)+": kept, it changed since Tego made it")
						return nil
					}
				}
				if err := removeIfPresent(f); err != nil {
					return err
				}
				p.forget(createdBackup, f)
				return nil
			}})
	}
}

// listedBackups are the copies the list of created things names (empty when it cannot be read).
func (e *uninstallEnv) listedBackups() []createdThing {
	c, err := loadCreated(e.home)
	if err != nil {
		return nil
	}
	return c.of(createdBackup)
}

// backupSuffix is what follows a start-up file's name in the name of a copy of it.
var backupSuffix = regexp.MustCompile(`^\.tego-backup(-[0-9]+)?$`)

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// keepGroup gives a rewritten file the group it had: the rewrite makes a new file, which would otherwise take the
// writer's own. It is best effort: a group the person is not in cannot be given back, and the mode is already kept.
func keepGroup(full string, before os.FileInfo) {
	s, ok := before.Sys().(*syscall.Stat_t)
	if !ok || s == nil || int(s.Gid) == os.Getegid() {
		return
	}
	_ = os.Chown(full, -1, int(s.Gid))
}

// ---- state, records, programs ---------------------------------------------------------------------------------

// stateFiles are the files Tego keeps under the home that are not the person's proof: the dashboard's log (it holds
// the sign-in link), the guide's installer log, the saved agent sign-ins and the last project.
var stateFiles = []struct{ rel, what string }{
	{".tego/dashboard.log", "the dashboard's log and sign-in link"},
	{".tego/setup-install.log", "the setup guide's installer log"},
	{".config/tego/agent.env", "your saved agent sign-ins"},
	{".config/tego/last-project", "the project `tego setup` set up last"},
}

func (e *uninstallEnv) scanState(p *uninstallPlan) {
	for _, s := range stateFiles {
		path := filepath.Join(e.home, s.rel)
		if !fileExists(path) {
			continue
		}
		s := s
		p.appendStep(groupTego, "remove "+e.tilde(path)+" ("+s.what+")", func(context.Context) error {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			// only when it is now empty: a link to a folder is never "empty" (os.Remove unlinks it whatever it points to)
			if dir := filepath.Dir(path); !isLink(dir) {
				_ = os.Remove(dir)
			}
			return nil
		})
		// the saved sign-ins are what a service of the person's logs in with: they stay while that service stays
		p.steps[len(p.steps)-1].keepWithServices = s.rel == ".config/tego/agent.env"
	}
}

// scanRuntimeFolder offers to remove each of Tego's folders under a runtime directory (scanRuntimeTego).
func (e *uninstallEnv) scanRuntimeFolder(p *uninstallPlan) {
	for _, dir := range e.runtimeTegos {
		e.scanRuntimeTego(p, dir)
	}
}

// scanRuntimeTego offers to remove dir, Tego's folder under a runtime directory, when it is empty, or holds only the
// folder of the slots kept for the person's checks with nothing listening in it: every run makes its own folder there
// and takes it away at its end, and a check leaves only the names of slots whose holders ended, so what stays is a
// folder that only a logout would clear (NixOS row, round ten). A folder that holds anything else, a run still going
// among it, or a slot a check holds, is never touched: os.Remove ends a directory only when it is empty.
func (e *uninstallEnv) scanRuntimeTego(p *uninstallPlan, dir string) {
	if dir == "" || isLink(dir) {
		return
	}
	var st unix.Stat_t
	if unix.Lstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != e.euid {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	slots := filepath.Join(dir, agent.KeptHelperFolder)
	what := "Tego's empty folder for runs, in your runtime folder"
	switch {
	case len(ents) == 0:
	case len(ents) == 1 && ents[0].Name() == agent.KeptHelperFolder && contracts.UnusedKeptSlots(slots):
		what += ", with the slots of your own checks, which none uses now"
	default:
		return
	}
	p.appendStep(groupTego, "remove "+e.tilde(dir)+" ("+what+")", func(context.Context) error {
		if err := contracts.RemoveUnusedKeptSlots(slots); err != nil {
			return err
		}
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTEMPTY) {
			return err
		}
		return nil
	})
}

func isLink(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}

// remainder counts what dir holds besides the state files this command removes.
func (e *uninstallEnv) remainder(dir string) (entries []os.DirEntry, present bool) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fileExists(dir)
	}
	skip := map[string]bool{}
	for _, s := range stateFiles {
		if filepath.Join(e.home, filepath.Dir(s.rel)) == dir {
			skip[filepath.Base(s.rel)] = true
		}
	}
	if dir == filepath.Join(e.home, ".config", "tego") {
		skip[filepath.Base(createdRel)] = true // the list of created things is kept to the end, whatever else is deleted
	}
	for _, d := range ents {
		if !skip[d.Name()] {
			entries = append(entries, d)
		}
	}
	return entries, true
}

func (e *uninstallEnv) scanRecords(ctx context.Context, p *uninstallPlan) {
	records := filepath.Join(e.home, ".tego")
	contracts := filepath.Join(e.home, ".config", "tego")
	var dirs []string
	var kept []string
	if ents, present := e.remainder(records); present && (len(ents) > 0 || !isDir(records)) {
		dirs = append(dirs, records)
		// the runs `tego status` lists: run-shaped directories only, not the dot files the folder holds beside them
		ids, _ := runIDsNewestFirst(filepath.Join(records, "runs"))
		runs := len(ids)
		kept = append(kept, fmt.Sprintf("your records in %s (%d run%s, the chain and the logs)", e.tilde(records), runs, plural(runs)))
	}
	if ents, present := e.remainder(contracts); present && (len(ents) > 0 || !isDir(contracts)) {
		dirs = append(dirs, contracts)
		n := 0
		if r, err := os.ReadDir(filepath.Join(contracts, "agents")); err == nil {
			for _, f := range r {
				if strings.HasSuffix(f.Name(), ".yaml") { // the rules; an agent's project link (.project) is not one
					n++
				}
			}
		}
		kept = append(kept, fmt.Sprintf("your contracts in %s (%d agent contract%s)", e.tilde(contracts), n, plural(n)))
	}
	if e.featureNotes != nil {
		p.notes = append(p.notes, e.featureNotes(ctx)...)
	}
	if e.recordsAt != "" && isDir(e.recordsAt) {
		line := "your records in " + e.tilde(e.recordsAt) + ", where ledger_root in your configuration puts them: delete that folder yourself"
		p.notes = append(p.notes, "Left "+line+".")
		p.outside = append(p.outside, line)
	}
	if len(dirs) == 0 {
		return
	}
	if !e.deleteRecords {
		p.kept = append(p.kept, "Kept: "+strings.Join(kept, " and ")+".")
	}
	for _, d := range dirs {
		d := d
		p.appendStep(groupRecords, "delete "+e.tilde(d)+" (cannot be undone)", func(ctx context.Context) error {
			target, wasLink := "", false
			if st, err := os.Lstat(d); err == nil && st.Mode()&os.ModeSymlink != 0 {
				target, _ = os.Readlink(d)
				wasLink = true
			}
			if err := e.deleteRecordsDir(ctx, d); err != nil {
				return err
			}
			if wasLink && !fileExistsLstat(d) {
				p.after = append(p.after, e.tilde(d)+" was a link to "+record.Printable(target)+": Tego removed the link only, and the folder it pointed to is left as it is.")
			}
			return nil
		})
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// deleteRecordsDir removes one of the records' folders. It refuses while a run is going (its record is being
// written), when it cannot tell, and for a folder this user does not own.
func (e *uninstallEnv) deleteRecordsDir(ctx context.Context, dir string) error {
	if e.liveRuns == nil {
		return errors.New("could not check whether a session is running, so nothing was deleted")
	}
	n, err := e.liveRuns(ctx)
	if err != nil {
		return fmt.Errorf("could not check whether a session is running (%v), so nothing was deleted", err)
	}
	if n > 0 {
		return fmt.Errorf("%d session%s still running: stop it (tego session stop), then run tego uninstall again", n, plural(n))
	}
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if uid, ok := ownerOf(st); ok && uid != e.euid {
		return errors.New("not owned by you")
	}
	if st.Mode()&os.ModeSymlink != 0 && dir == filepath.Join(e.home, ".config", "tego") {
		// a link into a dotfiles tree (the person's own setup): the link goes, as it did when the whole folder was removed, and
		// what it points to is theirs and is never emptied
		return os.Remove(dir)
	}
	if dir != filepath.Join(e.home, ".tego") && dir != filepath.Join(e.home, ".config", "tego") {
		return errors.New("not one of Tego's folders")
	}
	if dir == filepath.Join(e.home, ".config", "tego") {
		// the list of what Tego made goes last, with its own step: everything else in the folder goes now
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, d := range ents {
			if d.Name() == filepath.Base(createdRel) {
				continue
			}
			if err := os.RemoveAll(filepath.Join(dir, d.Name())); err != nil {
				return err
			}
		}
		_ = os.Remove(dir) // only when nothing is left in it
		return nil
	}
	return os.RemoveAll(dir)
}

// scanPrograms finds the installed tego and the tego-control beside it, and removes them only when they are Tego's
// and the user's to remove.
func (e *uninstallEnv) scanPrograms(p *uninstallPlan) {
	if e.self == "" || filepath.Base(e.self) != "tego" {
		return
	}
	if e.nix != nixos.NotStore {
		p.nix = e.nix // read-only files of a Nix build: never `sudo rm`, the configuration removes them
		if e.nix == nixos.HomeManager {
			p.managerOwns = homeManagerName
		}
		return
	}
	dir := filepath.Dir(e.self)
	if fileExists(filepath.Join(dir, "go.mod")) || fileExists(filepath.Join(dir, "..", "go.mod")) {
		p.notes = append(p.notes, "Left "+e.tilde(e.self)+": it sits in a source checkout (a go.mod is beside it), so it is a build, not an install.")
		return
	}
	var items []string // control first: the installer moves it first, and tego refuses a mismatched pair
	ctl := filepath.Join(dir, "tego-control")
	if st, err := os.Lstat(ctl); err == nil {
		switch {
		case !st.Mode().IsRegular():
			p.notes = append(p.notes, "Left "+e.tilde(ctl)+": it is not a plain file.")
		case !e.isPinnedControl(ctl):
			p.notes = append(p.notes, "Left "+e.tilde(ctl)+": it is not the tego-control this tego was built with.")
		default:
			items = append(items, ctl)
		}
	}
	items = append(items, e.self)
	writable := unix.Access(dir, unix.W_OK) == nil
	for _, it := range items {
		it := it
		st, err := os.Lstat(it)
		if err != nil {
			continue
		}
		if uid, ok := ownerOf(st); !writable || (ok && uid != e.euid) {
			p.sudo = append(p.sudo, "sudo rm "+shellQuote(it))
			continue
		}
		if len(p.dependents) > 0 {
			p.heldPrograms = append(p.heldPrograms, it)
			continue
		}
		what := "remove " + e.tilde(it) + " (the program Tego's installer put there)"
		p.appendStep(groupPrograms, what, func(context.Context) error {
			if err := os.Remove(it); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
	}
}

// isPinnedControl reports whether path holds the tego-control this build pins by SHA-256.
func (e *uninstallEnv) isPinnedControl(path string) bool {
	if e.pin == nil {
		return false
	}
	pin, ok := e.pin()
	if !ok {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 1<<30)); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == pin
}

// scanSystem names what a system-wide install leaves: files only root can remove. It touches none of them.
func (e *uninstallEnv) scanSystem(p *uninstallPlan) {
	var self os.FileInfo
	if e.self != "" {
		self, _ = os.Stat(e.self)
	}
	reload := false
	for _, pat := range e.systemPaths {
		if e.nix != nixos.NotStore && pat == "/etc/tego" {
			continue // the NixOS module writes it and removes it with the option
		}
		matches, _ := filepath.Glob(pat)
		sort.Strings(matches)
		for _, m := range matches {
			if st, err := os.Stat(m); err == nil && self != nil && os.SameFile(st, self) {
				continue // the running program: scanPrograms names it
			}
			if strings.Contains(m, "/etc/systemd/system/") && (strings.HasSuffix(m, ".service") || strings.HasSuffix(m, ".timer")) {
				if option := declaredUnitOption(m); option != "" {
					p.declared = append(p.declared, filepath.Base(m)+" (the option "+option+")")
					continue
				}
				if !strings.Contains(filepath.Base(m), "@.") { // a template has no instance to stop; its instances are listed by name
					p.sudo = append(p.sudo, "sudo systemctl disable --now "+unitWord(filepath.Base(m)))
				}
				p.sudo = append(p.sudo, "sudo rm "+shellQuote(m))
				reload = true
				continue
			}
			if isDir(m) {
				p.sudo = append(p.sudo, "sudo rm -r "+shellQuote(m))
				continue
			}
			p.sudo = append(p.sudo, "sudo rm "+shellQuote(m))
		}
	}
	if reload {
		p.sudo = append(p.sudo, "sudo systemctl daemon-reload")
	}
}

// declaredUnitOption is the NixOS option that declares the system unit at path when it is a link into the Nix store
// (systemd.services."name" or systemd.timers."name"), "" for any other file: the link is generated, and comes back at the
// next switch unless the option goes. Only NixOS has the option: elsewhere such a link is one a person made, and is
// disabled and removed like any other unit.
func declaredUnitOption(path string) string {
	if !nixos.Is() {
		return ""
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil || target == path || !nixos.InStore(target) {
		return ""
	}
	base := filepath.Base(path)
	if name, ok := strings.CutSuffix(base, ".timer"); ok {
		return `systemd.timers."` + name + `"`
	}
	return `systemd.services."` + strings.TrimSuffix(base, ".service") + `"`
}

// unitWord is a unit file's name as one shell word: as it is when systemd's own alphabet spells it (the glob's matches
// are named by whoever made the file, and the line is typed as printed), quoted otherwise.
func unitWord(name string) string {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@._:-", r)) {
			return shellQuote(name)
		}
	}
	if name == "" || name[0] == '-' {
		return shellQuote(name)
	}
	return name
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// ownerOf is the uid that owns the file info describes.
func ownerOf(st os.FileInfo) (int, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s != nil {
		return int(s.Uid), true
	}
	return 0, false
}

// ---- the real environment ---------------------------------------------------------------------------------------

// invokingHome is the clean home folder of euid: the passwd database's, else $HOME when it is absolute. It is
// cleaned here, where it enters, because underHome compares by prefix.
func invokingHome(euid int) (string, bool) {
	passwd, err := config.PasswdHome(euid)
	return chooseHome(passwd, err, os.Getenv("HOME"))
}

func chooseHome(passwd string, passwdErr error, env string) (string, bool) {
	if passwdErr == nil && filepath.IsAbs(passwd) {
		return filepath.Clean(passwd), true
	}
	if filepath.IsAbs(env) {
		return filepath.Clean(env), true
	}
	return "", false
}

func newRealUninstallEnv(stdout, stderr io.Writer) (*uninstallEnv, error) {
	euid := os.Geteuid()
	home, ok := invokingHome(euid)
	if !ok {
		return nil, errors.New("your home folder is not known")
	}
	self, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	tty := guideInteractive(stdout)
	return &uninstallEnv{
		runtimeTegos: runtimeTegosOf(os.Getenv("XDG_RUNTIME_DIR"), euid), systemUserUnitDir: "/etc/systemd/user",
		home: home, self: self, euid: euid, nix: nixos.HowInstalled(self, home), recordsAt: recordsElsewhere(home),
		in: os.Stdin, out: stdout, errOut: stderr, interactive: tty, color: tty,
		cgroupRoot: "/sys/fs/cgroup",
		systemctl:  userSystemctl, pin: handoff.PinnedSum, liveRuns: realLiveRuns, linger: realLinger(euid), lingerOff: realLingerOff(euid),
		systemPaths:  systemInstallPaths,
		featureNotes: featureUninstallNotes,
	}, nil
}

// recordsElsewhere is the folder the configuration puts the records in when that is not in ~/.tego; "" too for a
// configuration that cannot be read.
func recordsElsewhere(home string) string {
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return ""
	}
	root, err := ledgerRootOf(m)
	if err != nil {
		return ""
	}
	if rel, err := filepath.Rel(filepath.Join(home, ".tego"), root); err == nil && filepath.IsLocal(rel) {
		return ""
	}
	return root
}

// runtimeTegosOf are Tego's folders under the runtime directories of euid, xdg being $XDG_RUNTIME_DIR: the runs' one
// beneath it, and logind's, where the slots kept for the person's checks are whatever the variable says; a spelling of
// a folder already named (a link to logind's) is named once.
func runtimeTegosOf(xdg string, euid int) []string {
	var dirs, seen []string
	add := func(dir string) {
		real := dir
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			real = r
		}
		if !slices.Contains(seen, real) {
			dirs, seen = append(dirs, dir), append(seen, real)
		}
	}
	if filepath.IsAbs(xdg) {
		add(filepath.Join(xdg, agent.RuntimeDirName))
	}
	add(filepath.Join(config.LogindRuntimeRoot, strconv.Itoa(euid), agent.RuntimeDirName))
	return dirs
}

// systemInstallPaths are what a system-wide install leaves: root's programs and folder, and the system units a person
// or the NixOS module put under /etc/systemd/system (tego-warm.service among them). uninstall names them and the sudo
// commands that remove them, and touches none of them.
var systemInstallPaths = []string{
	"/etc/tego", "/etc/systemd/system/tego*.service", "/etc/systemd/system/tego*.timer",
	"/usr/local/bin/tego", "/usr/local/bin/tego-control", "/usr/bin/tego", "/usr/bin/tego-control", "/opt/tego",
}

// realLinger reads whether logind keeps the account's user manager running with nobody logged in: the file it makes for
// the account's name in /var/lib/systemd/linger. The off command is the one the guide's own enable command names, turned
// round, so both spell the account the same way.
func realLinger(uid int) func() (bool, string) {
	return func() (bool, string) {
		enable := lingerCommand(uid)
		name := strings.Trim(enable[strings.LastIndex(enable, " ")+1:], "'")
		if name == "" || strings.Contains(name, "/") {
			return false, ""
		}
		if _, err := os.Stat(filepath.Join("/var/lib/systemd/linger", name)); err != nil {
			return false, ""
		}
		return true, strings.Replace(enable, "enable-linger", "disable-linger", 1)
	}
}

// realLingerOff asks logind to turn the account's linger off, the way the account's own session may: no password prompt,
// no sudo. Where logind wants an administrator it answers so, and the caller names the sudo line instead.
func realLingerOff(uid int) func(context.Context) error {
	return func(ctx context.Context) error {
		enable := lingerCommand(uid)
		name := strings.Trim(enable[strings.LastIndex(enable, " ")+1:], "'")
		if name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, "-") {
			return errors.New("the account's name is not one Tego can pass on")
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		var out bytes.Buffer
		c := proc.Command("loginctl", "--no-ask-password", "disable-linger", name)
		c.Stdout, c.Stderr = &out, &out
		if err := runGuideCommand(ctx, c); err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(out.String()))
		}
		return nil
	}
}

// lingerOffWords is loginctl's refusal of disable-linger as it reads on Tego's screen. loginctl words the failure of
// disable-linger as "Could not enable linger" (its own message for both verbs), which on a screen that says Tego tried to turn
// linger off names the opposite act: the verb is put right and everything else stays as loginctl said it.
func lingerOffWords(s string) string {
	return strings.ReplaceAll(oneLine(s), "Could not enable linger", "Could not turn linger off")
}

// userSystemctl is askUserManager for a command that has something to say without the answer (uninstall, doctor, the
// relay): it gives a manager that does not answer up after 20 s.
func userSystemctl(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return askUserManager(ctx, args...)
}

// realLiveRuns counts the sessions still going, as tego session list reads them.
func realLiveRuns(ctx context.Context) (int, error) {
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return 0, err
	}
	_, sessions, err := allSessions(ctx, m)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range sessions {
		if s.running() {
			n++
		}
	}
	return n, nil
}
