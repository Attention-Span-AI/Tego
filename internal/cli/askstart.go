// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// An ask id is long to type, so approve, deny, alternate and ask forget also take its start. The start is resolved to
// the whole id here, on the client, and only the whole id is sent to a run's broker. It is resolved only against what
// the runs hold now: a run whose broker is gone holds nothing, and one that cannot be asked otherwise stops the command,
// since one match is then not known to be the only one.
//
// A command with no id never answers "the one that waits": another request may have taken its place since the person
// looked.

const (
	// askIDStartDigits is the fewest of an ask id's hex digits that stand for it.
	askIDStartDigits = 6
	// askIDForm is what a refusal tells a person to give.
	askIDForm = "q- and 32 hex digits, or q- and the first 6 or more of them"
)

// askIDStart reports whether s is "q-" and fewer hex digits than an ask id has, however few.
func askIDStart(s string) bool {
	digits, ok := strings.CutPrefix(s, "q-")
	return ok && len(digits) < 32 && strings.Trim(digits, "0123456789abcdef") == ""
}

// longAskIDStart reports whether s is a start of an ask id long enough to stand for one.
func longAskIDStart(s string) bool { return askIDStart(s) && len(s) >= len("q-")+askIDStartDigits }

// askHolding is an ask id a running run holds: a request that waits, with its line in the list, or a standing answer.
type askHolding struct{ run, id, line string }

// askStarting is the one id among held that begins with start. Otherwise it says why on errs, naming list, the command
// that shows what is held, and returns the exit code. One id that two runs hold, a standing answer carried into both,
// is one match.
func askStarting(name, start, what, list string, held []askHolding, errs io.Writer) (askHolding, int) {
	var matches []string
	var one askHolding
	seen := map[string]bool{}
	for _, h := range held {
		if strings.HasPrefix(h.id, start) && !seen[h.id] {
			seen[h.id], one = true, h
			matches = append(matches, h.run+" "+h.id)
		}
	}
	switch len(matches) {
	case 1:
		return one, identity.ExitOK
	case 0:
		message(errs, "", 0, 0, fmt.Sprintf("tego %s: no %s has an id that starts with %s; %s lists them", name, what, start, list), codeNotFound)
		return askHolding{}, identity.ExitFinding
	}
	message(errs, "", 0, 0, fmt.Sprintf("tego %s: %s is the start of more than one %s: %s; give more of the id", name, start, what, strings.Join(matches, ", ")), codeUsage)
	return askHolding{}, identity.ExitUsage
}

// waitingAskStarting is askStarting over the requests that wait in runs. The one it finds is shown on out as tego ask
// lists it, unless the answer is asked for as JSON: a start that was typed wrong is seen.
func waitingAskStarting(ctx context.Context, root, name, start string, runs []string, asJSON bool, out, errs io.Writer) (string, int) {
	var held []askHolding
	for _, r := range runs {
		if ctx.Err() != nil {
			return "", identity.ExitError
		}
		d := filepath.Join(root, r)
		target, err := askLauncher(d)
		var pending []ask.Summary
		if err == nil {
			pending, err = ask.ListFor(ctx, d, target.PID())
			_ = target.Close()
		}
		if err != nil && !noAskSocket(err) && !brokerWentAway(err) {
			message(errs, "", 0, 0, fmt.Sprintf("tego %s: %s could not be asked what waits (%v), so give the whole ask id", name, r, err), codeIO)
			return "", identity.ExitError
		}
		for _, p := range pending {
			held = append(held, askHolding{r, p.AskID, pendingLine(p)})
		}
	}
	one, code := askStarting(name, start, "waiting request", "tego ask", held, errs)
	if code == identity.ExitOK && !asJSON {
		if _, err := fmt.Fprintln(out, one.line); err != nil {
			return "", identity.ExitError // nobody would see which request the answer goes to
		}
	}
	return one.id, code
}

// standingAskStarting is askStarting over the standing answers of runs.
func standingAskStarting(ctx context.Context, root, start string, runs []string, errs io.Writer) (string, int) {
	var held []askHolding
	for _, r := range runs {
		if ctx.Err() != nil {
			return "", identity.ExitError
		}
		items, more, ok := standingOfRun(ctx, root, r, errs)
		if !ok || more > 0 {
			message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: not every standing answer of %s can be listed, so give the whole ask id", r), codeIO)
			return "", identity.ExitError
		}
		for _, it := range items {
			held = append(held, askHolding{run: r, id: it.AskID})
		}
	}
	one, code := askStarting("ask forget", start, "standing answer", "tego ask standing", held, errs)
	return one.id, code
}

// runAskByStart is approve, deny or alternate given only the start of an ask id: the one request among every running
// run's that begins with it, then answered as by its whole id.
func runAskByStart(ctx context.Context, name, start string, approve, always, asJSON bool, alternate string, out, errs io.Writer) int {
	if !longAskIDStart(start) {
		message(errs, "", 0, 0, fmt.Sprintf("tego %s: %q is not an ask id (%s); tego ask lists the pending ones", name, start, askIDForm), codeUsage)
		return identity.ExitUsage
	}
	root, ownerOnly, code := askRootWithAuthority(name, errs)
	if code != identity.ExitOK {
		return code
	}
	runs, err := runningRuns(root)
	if err != nil {
		message(errs, "", 0, 0, "tego "+name+": "+readText(err), readCode(err))
		return identity.ExitError
	}
	id, code := waitingAskStarting(ctx, root, name, start, runs, asJSON, out, errs)
	if code != identity.ExitOK {
		return code
	}
	return askByIDUnder(ctx, root, name, id, approve, always, asJSON, alternate, out, errs, ownerOnly)
}

// sayWhichAsk is approve or deny with no argument: what to type, and the requests that wait, as tego ask lists them.
// It answers none of them.
func sayWhichAsk(ctx context.Context, name string, asJSON bool, out, errs io.Writer) int {
	message(errs, "", 0, 0, fmt.Sprintf("tego %s: which request? give its ask id (%s); tego ask lists the pending ones", name, askIDForm), codeUsage)
	if asJSON {
		return identity.ExitUsage
	}
	root, code := askRoot("ask", errs)
	if code != identity.ExitOK {
		return identity.ExitUsage
	}
	all, brokers, _, err := pendingAcross(ctx, root, errs)
	if err != nil || len(all) == 0 {
		return identity.ExitUsage
	}
	// A list that cannot be written changes nothing: the command is a usage error either way.
	_ = writePendingAcross(out, root, false, all, brokers)
	return identity.ExitUsage
}
