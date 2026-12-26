// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The two verbs of `tego ask` that deal with the answers a person gave "always": the ones a running run holds, and taking
// one back. A contract whose ask.remember keeps them across the agent's restarts starts each run with the ones of the run
// before, so these are also how a person finds out what a restarted run answers on their behalf.

// askStandingRun is one running run's standing answers in `tego ask standing --json`.
type askStandingRun struct {
	Run      string                  `json:"run"`
	Standing []askproto.StandingItem `json:"standing"`
	More     int                     `json:"more,omitempty"`
}

// runAskStanding is `tego ask standing [run] [--agent NAME] [--json]`.
func runAskStanding(ctx context.Context, ref, agentName string, asJSON bool, out, errs io.Writer) int {
	if agentName != "" {
		return writeStartWithNone(out, agentName)
	}
	root, code := askRoot("ask", errs)
	if code != identity.ExitOK {
		return code
	}
	runs, code := standingRuns(root, ref, errs)
	if code != identity.ExitOK {
		return code
	}
	all := []askStandingRun{}
	failed := false
	for _, r := range runs {
		items, more, ok := standingOfRun(ctx, root, r, errs)
		switch {
		case !ok:
			failed = true
		case len(items) > 0:
			all = append(all, askStandingRun{Run: r, Standing: items, More: more})
		}
	}
	var werr error
	switch {
	case asJSON:
		werr = json.NewEncoder(out).Encode(struct {
			Root string           `json:"root"`
			Runs []askStandingRun `json:"runs"`
		}{root, all})
	case len(all) == 0:
		_, werr = fmt.Fprintf(out, "no standing answers in the %d running run(s) under %s\n", len(runs), root)
	default:
		for _, r := range all {
			for _, it := range r.Standing {
				if _, werr = fmt.Fprintln(out, r.Run, standingLine(it)); werr != nil {
					break
				}
			}
			if r.More > 0 {
				_, werr = fmt.Fprintf(out, "%s: %d more not shown\n", r.Run, r.More)
			}
		}
		if werr == nil {
			_, werr = fmt.Fprintln(out, "take one back with: tego ask forget <ask_id>, or every one of a run with: tego ask forget <run> --all")
		}
	}
	if werr != nil || failed {
		return identity.ExitError
	}
	return identity.ExitOK
}

// standingLine is one standing answer as a person reads it: its id, what it does, to what, and where it came from and how
// long it stands.
func standingLine(it askproto.StandingItem) string {
	verb := "allowed"
	switch {
	case it.Kind == askproto.StandingAlternate:
		verb = "gives another file for"
	case it.Kind == askproto.StandingTimeout:
		verb = "refused (nobody answered)"
	case !it.Approved:
		verb = "refused"
	}
	target := record.Printable(record.AskTargetWords(it.Rule, it.Target))
	if it.Target2 != "" {
		target += " -> " + record.Printable(it.Target2)
	}
	cut := ""
	if it.TargetTruncated || it.RuleTruncated {
		cut = " (cut)"
	}
	line := fmt.Sprintf("%s %s %s %s%s%s%s", it.AskID, verb, record.Printable(record.AskOpWord(it.Op, it.Rule)), target, cut, askCovers(it.Op, it.CoversCreate), standingSpan(it))
	if it.Kind == askproto.StandingAlternate || it.Kind == askproto.StandingTimeout {
		// Nobody gave it as an answer to keep: tego ask forget leaves it, and it is never kept for a later run.
		line += " (stays for this run: tego ask forget does not take it back)"
	}
	return line
}

// standingSpan is "; given in <run> on 12 Dec 09:14, kept until 19 Dec 09:13" for an answer carried from an earlier run, and
// "; given in this run" for one given in the run itself.
func standingSpan(it askproto.StandingItem) string {
	if it.Until.IsZero() {
		return "; given in this run, for the run"
	}
	return fmt.Sprintf("; given in %s on %s, kept until %s", it.Run, it.At.Local().Format("2 Jan 15:04"), it.Until.Local().Format("2 Jan 15:04"))
}

// writeStartWithNone is `tego ask standing --agent NAME`: no run is asked, and no file of the agent's is read or written.
// What the next start keeps depends on the facts it is started with, and the one thing a person controls is the contract.
func writeStartWithNone(out io.Writer, name string) int {
	_, err := fmt.Fprintf(out, "To start %s with none of the answers its earlier runs kept, change what its contract says (for example "+
		"its revision: key): the next start keeps nothing from before, whatever the earlier runs held. A comment or a change of "+
		"spacing is not a change. Answers a running run holds are taken back with: tego ask forget <run> --all\n", record.Printable(name))
	if err != nil {
		return identity.ExitError
	}
	return identity.ExitOK
}

// standingRuns is the runs `tego ask standing` and `forget` look at: the one named, or every running run.
func standingRuns(root, ref string, errs io.Writer) ([]string, int) {
	if ref != "" {
		if err := runOrSessionArg(ref); err != nil {
			message(errs, "", 0, 0, "tego ask: "+err.Error(), codeUsage)
			return nil, identity.ExitUsage
		}
		id, err := runIDUnder(ref, root)
		if err != nil {
			return nil, runRefFailed(errs, "ask", err)
		}
		return []string{id}, identity.ExitOK
	}
	runs, err := runningRuns(root)
	if err != nil {
		message(errs, "", 0, 0, "tego ask: "+readText(err), readCode(err))
		return nil, identity.ExitError
	}
	return runs, identity.ExitOK
}

// standingOfRun is run r's standing answers. ok is false for a run whose broker could not be reached (said on errs); a run
// that takes no approvals, or is going or gone, holds none and is passed over.
func standingOfRun(ctx context.Context, root, r string, errs io.Writer) (items []askproto.StandingItem, more int, ok bool) {
	d := filepath.Join(root, r)
	target, err := askLauncher(d)
	if err == nil {
		items, more, err = ask.StandingFor(ctx, d, target.PID())
		_ = target.Close()
	}
	switch {
	case err == nil:
		return items, more, true
	case errors.Is(err, askclient.ErrNoBroker) || noAskSocket(err) || brokerWentAway(err):
		return nil, 0, true
	}
	message(errs, "", 0, 0, fmt.Sprintf("tego ask: %s: %v", r, err), codeIO)
	return nil, 0, false
}

// runAskForget is `tego ask forget [run] <ask_id>` and `tego ask forget <run> --all`.
func runAskForget(ctx context.Context, ref, id string, all bool, out, errs io.Writer) int {
	if all == (id != "") || (all && ref == "") {
		message(errs, "", 0, 0, "tego ask forget: an ask id (tego ask standing lists them), or a run id and --all", codeUsage)
		return identity.ExitUsage
	}
	if id != "" && !ask.ValidID(id) && !longAskIDStart(id) {
		message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: %q is not an ask id (%s)", id, askIDForm), codeUsage)
		return identity.ExitUsage
	}
	root, code := askRoot("ask", errs)
	if code != identity.ExitOK {
		return code
	}
	runs, code := standingRuns(root, ref, errs)
	if code != identity.ExitOK {
		return code
	}
	ended := func(r string) int {
		message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: %s has ended; its answers stand in no run (%s)", r, endedWords(r)), codeNotRunning)
		return identity.ExitFinding
	}
	if longAskIDStart(id) {
		if ref != "" && askRunEnded(filepath.Join(root, runs[0])) {
			return ended(runs[0])
		}
		if id, code = standingAskStarting(ctx, root, id, runs, errs); code != identity.ExitOK {
			return code
		}
	}
	for _, r := range runs {
		if err := ctx.Err(); err != nil {
			return identity.ExitError
		}
		d := filepath.Join(root, r)
		target, err := askLauncher(d)
		if err != nil {
			if ref != "" && errors.Is(err, askclient.ErrNoBroker) {
				return ended(r)
			}
			continue
		}
		forgetID := id
		if ref == "" {
			// By id alone, the run is the one whose broker holds that answer.
			items, _, lerr := ask.StandingFor(ctx, d, target.PID())
			if lerr != nil || !holdsStanding(items, id) {
				_ = target.Close()
				continue
			}
		}
		n, ferr := ask.ForgetFor(ctx, d, target.PID(), forgetID)
		_ = target.Close()
		return finishForget(r, id, n, ferr, out, errs)
	}
	message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: no running run under %s holds a standing answer %s; tego ask standing lists them. An answer kept for an agent's next runs is taken back while that agent runs: start it, then type this again", root, id), codeNotFound)
	return identity.ExitFinding
}

func holdsStanding(items []askproto.StandingItem, id string) bool {
	for _, it := range items {
		if it.AskID == id {
			return true
		}
	}
	return false
}

// finishForget says what a forget did, or why it did nothing, and the exit code.
func finishForget(run, id string, n int, err error, out, errs io.Writer) int {
	switch {
	case err == nil && id != "":
		_, _ = fmt.Fprintf(out, "%s: forgot %s; the next request for it is held for a person again\n", run, id)
		return identity.ExitOK
	case err == nil:
		_, _ = fmt.Fprintf(out, "%s: forgot %d standing answer(s); each next request for them is held for a person again\n", run, n)
		return identity.ExitOK
	case errors.Is(err, askproto.ErrNotStanding):
		message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: %s does not hold the standing answer %s (never given, already forgotten or run out); tego ask standing %s lists them", run, id, run), codeNotFound)
		return identity.ExitFinding
	case errors.Is(err, askproto.ErrUnauthorized):
		message(errs, "", 0, 0, "tego ask forget: "+err.Error()+": the run's broker serves only its owner or root, from outside every run", codeIO)
		return identity.ExitError
	}
	switch {
	case askclient.GaveUp(err):
		// The run's broker may be still waiting for a request that took the answer, and then take it back.
		message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: no reply from %s in time (%v); the answer may still be taken back: tego ask standing %s shows what stands", run, readText(err), run), codeIO)
	case n > 0:
		message(errs, "", 0, 0, fmt.Sprintf("tego ask forget: %d answer(s) forgotten, then: %v; the rest still stand", n, err), codeIO)
	default:
		message(errs, "", 0, 0, "tego ask forget: "+readText(err)+"; the answer still stands", codeIO)
	}
	return identity.ExitError
}
