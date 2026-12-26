// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/attention-span-ai/tego/internal/platform/peer"
	"github.com/attention-span-ai/tego/internal/platform/whereami"
	"github.com/attention-span-ai/tego/internal/runscope"
)

// codeGoverned is the diagnostic of a change refused because the caller sits inside a run.
const codeGoverned = "governed"

// selfAnswer is peer.Self: whether this process is outside every tego run made inside its cgroup namespace, with
// three answers of which only Outside permits (inside a run's cgroup or a look-alike, and anything that cannot be
// shown, both refuse). Tests replace it.
var selfAnswer = peer.Self

// notOutside is the sentence of a refusal for an answer that is not outside. "A governed agent" is said only when
// this process's own cgroup path shows a run (agentCannot is what such an agent may not do). Any other answer says
// that this process cannot be shown to be outside every run, and why; where the reason is one the person can act
// on (no systemd at the top, a session that is not up, root), that line comes first. refused is what did not
// happen, and after, when not "", what else is true ("nothing was written").
func notOutside(name string, a runscope.Answer, agentCannot, refused, after string) string {
	if after != "" {
		after = "; " + after
	}
	words := whereami.Words()
	why := runscope.WhyWith(a, words)
	advice := runscope.AdviceWith(a, words)
	if advice != "" {
		advice = "; " + advice
	}
	switch {
	case runscope.SaysGoverned(a):
		return "tego " + name + ": a governed agent " + agentCannot + ": " + why + after + advice
	case runscope.PlainFirstWith(a, words):
		return "tego " + name + ": " + why + "; until then tego cannot show that this process is outside " +
			"every tego run, so " + refused + after
	}
	return "tego " + name + ": " + refused + ": this process cannot be shown to be outside every tego run: " +
		why + after + advice
}

// selfRun is the run this process is inside, read strictly: runscope.GovernedBy of the one cgroup v2 path
// /proc/self/cgroup names (runscope.Unified). "" with no error when the path names no run (it may still look like
// one, which selfAnswer reports). Tests replace it.
var selfRun = func() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	cg, err := runscope.Unified(b)
	if err != nil {
		return "", err
	}
	return runscope.GovernedBy(cg), nil
}

// refuseGoverned is the governed-agent refusal of the commands a run may not use on its own governance or another's:
// tego unblock, pause and resume among them, and tego rule's write (in its own words). A process inside a run is that run's agent
// or one of its children, and an agent cannot lift what governs it, nor what governs another run, as the dashboard
// refuses the same change from a connection made inside a run (internal/control/web governed.go) and ask.sock refuses
// an answer from one (internal/platform/peer). It writes the refusal and reports true when the caller is inside a run.
// What it does not stop: a same-user process outside every run, which can write the files itself
// (docs/adr/0123-dashboard-threat-model.md).
func refuseGoverned(name string, stderr io.Writer) bool {
	a := selfAnswer()
	if a.Outside() {
		return false
	}
	// The target may be the caller's own run or another (pause and unblock name any run), so the words cover both.
	message(stderr, "", 0, 0, notOutside(name, a, "cannot change its own governance, nor another run's",
		"the change was refused", ""), codeGoverned)
	return true
}

// refuseInsideRun refuses a command that a run's agent could not finish anyway, since its rules keep it out of Tego's own
// folder: it reads why, and not an error about a file. Only a caller whose own cgroup path shows a run is refused. One that
// cannot be placed may be a person, who must be able to stop a run and clean up on any machine: it goes on, and an agent
// among such callers still meets the run's rules.
func refuseInsideRun(name, agentCannot string, stderr io.Writer) bool {
	a := selfAnswer()
	if !runscope.SaysGoverned(a) {
		return false
	}
	message(stderr, "", 0, 0, notOutside(name, a, agentCannot, "", ""), codeGoverned)
	return true
}

// blockVia is the "via" of the change `tego block` records: "cli", or "cli inside run <id>" when the caller is inside
// the run it blocks in (the only run refuseCrossRun lets it name), so the record does not show a block an agent placed
// on its own run as placed from a terminal.
func blockVia() string {
	if selfAnswer().Outside() {
		return "cli"
	}
	if own, err := selfRun(); err == nil && own != "" {
		return "cli inside run " + own
	}
	return "cli"
}

// refuseCrossRun is the governed-agent refusal of a narrowing aimed at another run: tego block from inside a
// run. A block only takes away, so an agent may still narrow its own run; on another run it could starve that run's
// agent (block sh, or the agent's own program) while the record showed the block as placed from a terminal. It writes
// the refusal and reports true unless the caller is outside every run or target is the caller's own run. It fails
// closed: a caller that cannot be shown to be outside every run (selfAnswer), and one whose own run cannot be named
// (an unreadable cgroup file, a path that only looks like a run's), is refused whatever the target.
func refuseCrossRun(name, target string, stderr io.Writer) bool {
	a := selfAnswer()
	if a.Outside() {
		return false
	}
	own, err := "", error(nil)
	if runscope.SaysGoverned(a) {
		own, err = selfRun()
		if err == nil && own != "" && own == target {
			return false
		}
	}
	var why string
	switch {
	case !runscope.SaysGoverned(a):
		message(stderr, "", 0, 0, notOutside(name, a, "", "the change was refused", ""), codeGoverned)
		return true
	case err != nil:
		why = "this process's own run cannot be named: " + err.Error()
	case own == "":
		why = "this process looks inside a tego run, but its cgroup names none, so its own run cannot be named"
	default:
		why = fmt.Sprintf("this process is inside run %s, and the change names run %s", own, target)
	}
	message(stderr, "", 0, 0, fmt.Sprintf("tego %s: a process inside a tego run cannot change another run's governance (%s); "+
		"run it from a terminal outside any tego run", name, why), codeGoverned)
	return true
}
