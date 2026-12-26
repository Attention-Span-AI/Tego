// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/handoff"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// The nouns tego hands to tego-control (ADR 0100 (2)): `tego serve ...` and the rest open the tego-control beside
// this binary, verify its sealed copy against the build's pin, and exec it with the noun and every argument
// verbatim. tego links none of their code (TestEngineLinksNoControl); the list is internal/handoff's.
func init() {
	for _, n := range handoff.Nouns() {
		register(handOffCommand(n))
	}
}

// openControl is handoff.Open; a variable so a test can count the handoffs a command makes.
var openControl = handoff.Open

// execControl lets handoff tests inspect argv without replacing the test process.
var execControl = handoff.Exec

// handOffCommand is the engine's command for one of tego-control's nouns. Usage marks it "(tego-control)". A noun this
// build does not have yet is hidden from the command list (writeUsage names it on its "planned" line); calling it
// still hands off, and tego-control says it is not built [not-built].
func handOffCommand(n handoff.Noun) func() Command {
	return func() Command {
		return Command{
			Name:    n.Name,
			Hidden:  !n.Built,
			Summary: "(" + handoff.Name + ") " + n.Summary,
			Usage:   "... (" + handoff.Name + " " + n.Name + " -h lists its flags)",
			Raw: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
				if t, ok := treeOf(n.Name); ok && isTreeVerb(t, args) {
					return runNoun(ctx, t, args, stdout, stderr) // tego rules create|edit|check|learn are the engine's
				}
				pos := 0
				if n.Name == "rules" {
					// Control's rules flags are boolean; Parse leaves the positional reference after flags or --.
					fs := flag.NewFlagSet("rules", flag.ContinueOnError)
					fs.SetOutput(io.Discard)
					fs.Bool("json", false, "")
					fs.Bool("last", false, "")
					if err := fs.Parse(args); err != nil {
						pos = len(args) // Let control diagnose unknown flags without interpreting their values.
					} else {
						pos = len(args) - fs.NArg()
					}
				}
				if t, ok := treeOf(n.Name); ok && pos < len(args) {
					// tego rules also takes a run or a session, whose names no verb is close to.
					if _, _, session := sessionShape(args[pos]); !session && nearWord(args[pos], t.verbNames()) != "" {
						return unknownVerb(t, args[pos], stderr)
					}
				}
				if pos < len(args) && !strings.HasPrefix(args[pos], "-") {
					// A session's name (tego-sample-7f3a), which tego-control does not know, is handed on as its run id.
					if dir, ok := sessionRunIn(args[pos], &machineOnce{stderr: io.Discard}); ok {
						args = append([]string(nil), args...)
						args[pos] = filepath.Base(dir)
					}
				}
				return handOff(ctx, n.Name, args, stderr)
			},
		}
	}
}

// handOff opens and execs tego-control. It returns only when the handoff was refused or the exec failed: one line on
// stderr with the reason code, and the code's exit.
//
// Opening takes seconds on a busy machine, and a SIGTERM or SIGINT caught meanwhile is only in ctx: the exec would drop
// it, and tego-control would run on until the service manager kills it. So a stop ends the command here. `tego serve`
// then exits 0, as the dashboard does when it is stopped, and its unit does not count as failed.
func handOff(ctx context.Context, noun string, args []string, stderr io.Writer) int {
	b, err := openControl()
	if err == nil && ctx.Err() != nil {
		_ = b.Close()
		if noun == "serve" {
			return identity.ExitOK
		}
		message(stderr, "", 0, 0, "tego "+noun+": interrupted", codeIO)
		return identity.ExitError // R25: interrupted before it began
	}
	if err == nil {
		err = execControl(b, append([]string{noun}, args...), nil)
		_ = b.Close()
	}
	var e *handoff.Error
	if errors.As(err, &e) {
		message(stderr, "", 0, 0, "tego "+noun+": "+e.Error(), e.Code)
		return handoff.Exit(e.Code)
	}
	message(stderr, "", 0, 0, "tego "+noun+": "+err.Error(), codeIO)
	return identity.ExitError // R25: Tego's own error
}
