// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The user manager puts every instance of a template unit in a slice of the template's own name, app-<template>.slice,
// and keeps that slice loaded and active until the manager stops (at logout) even after the last instance is gone. The
// example units' templates are tego-agent@ and tego-agent-restart@, so these two are the slices Tego's examples make.
// They are the only slices this command ever looks at.
var exampleSlices = []string{`app-tego\x2dagent.slice`, `app-tego\x2dagent\x2drestart.slice`}

// stepKept is what a step's do returns when it deliberately did nothing: the removal is not failed, nothing is reported as
// done, and the sentence goes on the last screen with what was left.
type stepKept struct{ line string }

func (k stepKept) Error() string { return k.line }

// stepDone is what a step's do returns when it is done and its result line is not its plan's text in the past tense: line
// is said in its place, and nothing when it is empty.
type stepDone struct{ line string }

func (d stepDone) Error() string { return d.line }

// sliceNames are the example slices the user manager has loaded.
func (e *uninstallEnv) sliceNames(ctx context.Context) []string {
	out, err := e.systemctl(ctx, "list-units", "--all", "--plain", "--no-legend", "--no-pager", "app-tego*.slice")
	if err != nil {
		return nil
	}
	have := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for len(f) > 0 && (f[0] == "●" || f[0] == "*" || f[0] == "×" || f[0] == "○") {
			f = f[1:]
		}
		if len(f) > 0 {
			have[f[0]] = true
		}
	}
	var found []string
	for _, n := range exampleSlices {
		if have[n] {
			found = append(found, n)
		}
	}
	return found
}

// sliceHolds says what is in the slice: "" when it holds no unit and no process, else the words for what it holds. An
// answer it cannot get is "cannot tell", never "empty": a slice is stopped only when the manager says nothing is in it and
// its cgroup says the same, because stopping a slice stops everything in it.
func (e *uninstallEnv) sliceHolds(ctx context.Context, slice string) string {
	out, err := e.systemctl(ctx, "list-dependencies", "--reverse", "--plain", "--no-legend", "--no-pager", slice)
	if err != nil {
		return "Tego could not ask your user service manager what is in it"
	}
	var members []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for len(f) > 0 && strings.Trim(f[0], "●○×*├└│─ ") == "" {
			f = f[1:]
		}
		if len(f) == 0 {
			continue
		}
		if name := strings.Trim(f[0], "●○×*├└│─"); name != slice && name != "" {
			members = append(members, name)
		}
	}
	if len(members) > 0 {
		return "it holds " + strings.Join(uniqueSorted(members), ", ")
	}
	cg, err := e.systemctl(ctx, "show", "--property=ControlGroup", "--value", slice)
	if err != nil {
		return "Tego could not ask your user service manager where its processes are"
	}
	if cg = strings.TrimSpace(cg); cg == "" {
		return "" // the manager has made no cgroup for it: nothing can run in it
	}
	if e.cgroupRoot == "" || !strings.HasPrefix(cg, "/") || strings.Contains(cg, "..") {
		return "Tego could not look at its processes"
	}
	dir := filepath.Join(e.cgroupRoot, cg)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return "Tego could not look at its processes"
	}
	for _, d := range entries {
		if d.IsDir() {
			return "it holds a unit's process group (" + d.Name() + ")"
		}
	}
	procs, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "Tego could not look at its processes"
	}
	if strings.TrimSpace(string(procs)) != "" {
		return "a process still runs in it"
	}
	return ""
}

// scanSlices adds the one step that lets go of an example slice the manager still holds: it stops the slice only when,
// at the time the step runs (after the services above are stopped), it holds no unit and no process. Otherwise the step
// stops nothing and says why on the last screen. It runs in the group of what Tego made, so it needs no answer: an empty
// slice is nothing of the person's.
func (e *uninstallEnv) scanSlices(ctx context.Context, p *uninstallPlan) {
	for _, slice := range e.sliceNames(ctx) {
		name := slice
		p.appendStep(groupTego, "stop the empty slice "+name+" (the user manager made it for an agent service; it stays only if something still runs in it)",
			func(ctx context.Context) error {
				if why := e.sliceHolds(ctx, name); why != "" {
					return stepKept{fmt.Sprintf("%s: left loaded, %s; it goes when the services in it are stopped, or when you log out", name, why)}
				}
				if out, err := e.systemctl(ctx, "stop", name); err != nil && !strings.Contains(strings.ToLower(out), "not loaded") {
					return fmt.Errorf("systemctl --user stop %s: %v: %s", name, err, strings.TrimSpace(out))
				}
				return nil
			})
	}
}
