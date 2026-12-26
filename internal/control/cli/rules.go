// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/profilesrc"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdRules) }

func cmdRules() Command {
	return Command{Name: "rules", Summary: "show a run's rules, their enforcement and hits", Usage: "<run> | --last [--json] | history <agent | file> [--json] | undo <agent | file> [<id>] [--yes]",
		Run: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			if len(args) > 0 && (args[0] == "history" || args[0] == "undo") {
				return rulesHistoryVerb(ctx, args[0], args[1:], stdout, stderr)
			}
			fs := flag.NewFlagSet("tego rules", flag.ContinueOnError)
			fs.SetOutput(stderr)
			fs.Usage = func() {
				fmt.Fprintln(stderr, "usage: tego rules <run> | --last [--json]")
				fmt.Fprintln(stderr, "   or: tego rules history <agent | file> [--json]")
				fmt.Fprintln(stderr, "   or: tego rules undo <agent | file> [<id>] [--yes]")
				fs.PrintDefaults()
			}
			asJSON := fs.Bool("json", false, "print the same rules view as the dashboard, as versioned JSON")
			last := fs.Bool("last", false, "select the newest run")
			var positional []string
			for len(args) > 0 {
				if err := fs.Parse(args); err != nil {
					if errors.Is(err, flag.ErrHelp) {
						return identity.ExitOK
					}
					return identity.ExitUsage
				}
				rest := fs.Args()
				consumed := args[:len(args)-len(rest)]
				if len(consumed) > 0 && consumed[len(consumed)-1] == "--" {
					positional = append(positional, rest...)
					break
				}
				args = rest
				if len(args) == 0 {
					break
				}
				positional, args = append(positional, args[0]), args[1:]
			}
			if (*last && len(positional) != 0) || (!*last && len(positional) != 1) {
				diag(stderr, "tego rules needs one run id or --last", codeUsage, "run tego rules --last")
				return identity.ExitUsage
			}
			mr := loadMachineReport(config.TrustAbort)
			for _, d := range mr.diags {
				fmt.Fprintln(stderr, d.String())
			}
			if mr.err != nil {
				code := config.CodeInvalid
				if errors.Is(mr.err, config.ErrUntrusted) {
					code = config.CodeUntrusted
				}
				diag(stderr, "tego rules: "+mr.err.Error(), code, "repair the config layer, then run tego rules --last")
				return identity.ExitError
			}
			root, err := ledgerRootOf(mr.m, mr.secure)
			if err != nil {
				diag(stderr, "tego rules: "+err.Error(), codeIO, "check ledger_root in TEGO_CONFIG")
				return identity.ExitError
			}
			ref := ""
			if len(positional) == 1 {
				ref = positional[0]
			}
			id, err := rulesRunID(root, ref, *last)
			if err != nil {
				if errors.Is(err, errRulesNoRuns) {
					diag(stderr, "tego rules: there are no runs yet", codeNotFound, "run tego rules create --preset no-secrets,repo-only-writes --write ./out, then tego run agent.yaml")
					return identity.ExitError
				}
				code := identity.ExitError
				if errors.Is(err, errRulesRun) {
					code = identity.ExitUsage
				}
				reason := codeIO
				if code == identity.ExitUsage {
					reason = codeUsage
				}
				diag(stderr, "tego rules: "+err.Error(), reason, "tego status --all lists the runs")
				return code
			}
			anchor, err := reportAnchorPath(mr)
			if err != nil {
				diag(stderr, "tego rules: "+err.Error(), codeIO, "check the chain anchor, then run tego rules --last")
				return identity.ExitError
			}
			v := rulesview.InForce(ctx, root, id, rulesview.Options{Machine: mr.m, Anchor: anchor, Profiles: profilesrc.Chain(mr.m)})
			if v.Err != "" {
				diag(stderr, "tego rules: "+v.Err, codeIO, "run tego events "+id+" --verify")
				return identity.ExitError
			}
			if *asJSON {
				err = json.NewEncoder(stdout).Encode(struct {
					V int `json:"v"`
					*rulesview.InForceView
				}{1, v})
			} else {
				err = writeRules(stdout, v)
			}
			if err != nil {
				diag(stderr, "tego rules: "+err.Error(), codeIO, "check the output destination")
				return identity.ExitError
			}
			if v.LiveErr != "" {
				return identity.ExitError
			}
			return identity.ExitOK
		}}
}

var (
	errRulesRun    = errors.New("no unique run")
	errRulesNoRuns = errors.New("there are no runs yet")
)

func rulesRunID(root, ref string, last bool) (string, error) {
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var ids []string
	for _, e := range entries {
		id := e.Name()
		if !ledger.IsRunID(id) {
			continue
		}
		// A prefix must extend four characters past r-<host8>-, as the engine's run arguments do.
		if last && e.IsDir() || id == ref || len(ref) >= 15 && strings.HasPrefix(id, ref) || len(ref) >= 4 && strings.HasSuffix(id, ref) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		if last {
			return "", errRulesNoRuns
		}
		return "", fmt.Errorf("%w: %q matches no run", errRulesRun, ref)
	}
	slices.SortFunc(ids, func(a, b string) int { return ledger.CompareRunIDs(b, a) })
	if last {
		for _, id := range ids {
			size, err := recordSize(filepath.Join(root, id))
			if errors.Is(err, os.ErrNotExist) {
				continue // A launch can end before it creates or appends its first event.
			}
			if err != nil {
				return "", fmt.Errorf("run %s: inspect events: %w", id, err)
			}
			if size < 0 {
				return "", fmt.Errorf("run %s: events is not a regular file", id)
			}
			if size > 0 {
				return id, nil // Read/verification errors must reach InForce, never select an older record.
			}
		}
		return "", errRulesNoRuns
	}
	if len(ids) == 1 {
		return ids[0], nil
	}
	return "", fmt.Errorf("%w: %q matches several runs; give more of its id", errRulesRun, ref)
}

func writeRules(w io.Writer, v *rulesview.InForceView) error {
	p := record.Printable
	var b strings.Builder
	fmt.Fprintf(&b, "Rules for run %s (%s), tier %s\n", p(v.Run), p(v.View.Agent), p(v.View.Tier))
	if v.Ended {
		b.WriteString("The run has ended; these are the rules it ran with.\n")
	}
	if v.PositionsWhy != "" {
		fmt.Fprintf(&b, "Sources: run copy (%s).\n", p(v.PositionsWhy))
	}
	for _, note := range v.View.Notes {
		fmt.Fprintf(&b, "%s\n", p(note))
	}
	for _, g := range v.View.Groups {
		if len(g.Rules) == 0 && g.Default == "" {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", p(g.Title))
		if g.Lede != "" {
			fmt.Fprintf(&b, "  %s\n", p(g.Lede))
		}
		for _, r := range g.Rules {
			fmt.Fprintf(&b, "  %s", p(r.Sentence))
			if r.EnforcedText != "" {
				fmt.Fprintf(&b, " [%s]", p(r.EnforcedText))
			}
			fmt.Fprintf(&b, " (hits: %d; %s", r.Hits, p(r.Source.Origin))
			if r.Source.File != "" {
				fmt.Fprintf(&b, " %s:%d", p(r.Source.File), r.Source.Line)
			}
			b.WriteString(")\n")
		}
		if g.Default != "" {
			fmt.Fprintf(&b, "  %s (hits: %d)\n", p(g.Default), g.DefaultHits)
		}
	}
	for _, r := range v.EndedLive {
		fmt.Fprintf(&b, "\n%s (hits: %d)\n", p(r.Sentence), r.Hits)
	}
	if v.LiveErr != "" {
		fmt.Fprintf(&b, "Live blocks could not be read: %s\n", p(v.LiveErr))
	}
	if v.Pending != nil {
		if v.Pending.Unchecked {
			b.WriteString("\nThe rules file was edited after this run started; its current rules could not be compared.\n")
		} else {
			b.WriteString("\nThe rules file differs from this run.\n")
		}
		fmt.Fprintf(&b, "Check it with tego rules check %s\n", shellArg(p(v.Source)))
	}
	fmt.Fprintf(&b, "\nNext: tego session show %s\n", p(v.Run))
	_, err := io.WriteString(w, b.String())
	return err
}

func shellArg(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// recordSize is the size of run directory dir's record, -1 when events.jsonl is not a regular file. A record that is one
// file is looked at as it always was, by one lstat of events.jsonl; when that file is not there the record may be the
// segments of a split run (ledger.RecordStat), and it is os.ErrNotExist when there is none.
func recordSize(dir string) (int64, error) {
	st, err := os.Lstat(filepath.Join(dir, ledger.EventsFile))
	if err == nil {
		if !st.Mode().IsRegular() {
			return -1, nil
		}
		return st.Size(), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	info, serr := ledger.RecordStat(dir)
	if serr != nil {
		return 0, serr
	}
	return info.Size, nil
}
