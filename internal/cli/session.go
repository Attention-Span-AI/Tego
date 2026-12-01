// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/registry"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// sessionName is how a session is named to a person: its agent, a dash and the last four characters of its run id
// (tego-sample-7f3a). The four are the end of the id's random part, so every command that takes a run also takes them
// alone (expandRunAbbrev), and with the agent in front two agents' sessions never share a name by chance.
func sessionName(agentName, runID string) string {
	if agentName == "" {
		agentName = "session"
	}
	if len(runID) < minRunAbbrev {
		return agentName
	}
	return agentName + "-" + runID[len(runID)-minRunAbbrev:]
}

// sessionShape splits a session name into its agent and the run id's last four characters.
func sessionShape(ref string) (agentName, end string, ok bool) {
	i := strings.LastIndexByte(ref, '-')
	if i < 1 || len(ref)-i-1 != minRunAbbrev || !registry.IsName(ref[:i]) || !registry.IsName(ref[i+1:]) {
		return "", "", false
	}
	return ref[:i], ref[i+1:], true
}

// runOrSessionArg validates an explicit run reference before loading account state.
func runOrSessionArg(ref string) error {
	if _, _, ok := sessionShape(ref); ok {
		return nil
	}
	return runIDArg(ref)
}

// sessionRun is the id of the one run under root that the session name ref names: its id ends with the name's last
// four characters and its agent is the name's agent.
func sessionRun(ref, root string) (string, bool) {
	name, end, ok := sessionShape(ref)
	if !ok {
		return "", false
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", false
	}
	found := ""
	for _, e := range entries {
		id := e.Name()
		if !e.IsDir() || !ledger.IsRunID(id) || !strings.HasSuffix(id, end) {
			continue
		}
		if a := sessionAgent(filepath.Join(root, id), id); a != name {
			continue
		}
		if found != "" {
			return "", false // two sessions of one name: the run ids tell them apart
		}
		found = id
	}
	return found, found != ""
}

// sessionAgent reads the identity through a directory opened without following a run-folder link.
// Bind the first record to the folder before using its agent as a session name.
func sessionAgent(path, id string) string {
	d, err := sys.Own(unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0))
	if err != nil {
		return ""
	}
	defer func() { _ = d.Close() }()
	r, err := ledger.OpenReaderAt(d, path)
	if err != nil {
		return ""
	}
	defer func() { _ = r.Close() }()
	for e, err := range r.Iter() {
		if err != nil || e.Kind != record.KindRunStart || e.Run != id {
			return ""
		}
		return e.Agent
	}
	return ""
}

// sessionRunIn is sessionRun under the machine's ledger root, as a run directory.
func sessionRunIn(ref string, mc *machineOnce) (string, bool) {
	if _, _, ok := sessionShape(ref); !ok {
		return "", false
	}
	m, err := mc.load()
	if err != nil {
		return "", false
	}
	root, err := ledgerRootOf(m)
	if err != nil {
		return "", false
	}
	id, ok := sessionRun(ref, root)
	if !ok {
		return "", false
	}
	return filepath.Join(root, id), true
}

// sessionStarted prints the session's name once the run has started, then tells next, if any. In a terminal (quiet)
// it is the start of the two lines a person reads around their agent: the session, its rules file and where to watch
// it live (the dashboard's run page, which a browser that opened the dashboard is signed in to).
func sessionStarted(rt *agent.RuleTable, stderr io.Writer, quiet *runTerminal, next func(tegoruntime.StartedRun) error) func(tegoruntime.StartedRun) error {
	name := ""
	if rt != nil && rt.Contract != nil {
		name = rt.Contract.Name
	}
	return func(s tegoruntime.StartedRun) error {
		// a line that cannot be written does not end the run
		if quiet != nil {
			where := fmt.Sprintf("http://127.0.0.1:%d/runs/%s", quiet.port, s.ID)
			if quiet.windows {
				// Inside Tego's Linux on a Windows PC that address reaches WSL's own forwarding, which the dashboard
				// refuses; the Windows tego command opens the dashboard through its relay (ADR 0123).
				where = "open it with: tego dashboard (from Windows)"
			}
			_, _ = io.WriteString(stderr, fitTerminal(stderr, fmt.Sprintf("\n  ✓ Started run %s%s\n      Watch it live: %s\n\n",
				sessionName(name, string(s.ID)), quiet.rules, where)))
		}
		if next != nil {
			return next(s)
		}
		return nil
	}
}

// runTerminal is a tego run whose stderr is a terminal and that was not asked for -v: it prints a person's two lines
// (started, ended) in place of the notes and the summary a script reads.
type runTerminal struct {
	rules string // " · rules ~/.config/tego/agents/x.yaml", or ""
	port  int    // the dashboard's port
	// windows is a run in Tego's Linux on a Windows PC, where the dashboard's loopback link does not work from a
	// Windows browser.
	windows bool
}

// quietRun is the runTerminal of a run, nil when it prints what it always has.
func quietRun(o runOptions, m *config.Machine, src *record.ContractSource, stderr io.Writer) *runTerminal {
	if ow, ok := stderr.(*outputWriter); !ok || ow.dst != os.Stderr {
		return nil // a test's buffer, or a command run inside another
	}
	if o.cmd != "" || o.verbose || !stderrIsTerminal() {
		return nil
	}
	q := &runTerminal{port: 8484, windows: setupHost() == hostWindows}
	if m.ServePort.Source.Layer != config.LayerBuiltin && m.ServePort.Value != 0 {
		q.port = m.ServePort.Value
	}
	if src != nil && src.Path != "" {
		q.rules = " · rules " + record.Printable(tildeHome(src.Path, m.Home))
		if b, err := readRulesPath(src.Path); err == nil {
			if l := chosenRulesLine.FindSubmatch(b); l != nil {
				q.rules += " (setup name from file comment: " + strconv.Quote(record.Printable(string(l[1]))) + ")"
			}
		}
	}
	return q
}

// chosenRulesLine is the line tego start writes into the rules files it makes (withRulesLine).
var chosenRulesLine = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(rulesLinePrefix) + `(.+)$`)

// ended is a run's closing lines in a terminal. An ordinary run that ended well says so in three plain lines: that it
// finished and under which protection level, what Tego did (refused, asked, wrote, and that the record checks out),
// and where the rest is. It is the calm form; any run that needs more than that said (it did not simply exit, its
// record is incomplete or unchecked, a refusal needs a word of its own) gets the full summary instead, and ended returns
// false so the caller adds its next step. The tier's declared blind spot (the record that does not list reads at Basic
// protection) does not make a run uncalm: the third line names it and the receipt, where the full sentence is kept,
// says it in full. With -v, a pipe or a file the summary below is what it always was.
func (q *runTerminal) ended(stderr io.Writer, name string, sum *endSummary) bool {
	limit, calm := sum.calm()
	if !calm {
		_, _ = io.WriteString(stderr, fitTerminal(stderr, sum.text()+sum.readsLineShown()))
		return false
	}
	session := record.Printable(sessionName(name, sum.run))
	who := "the agent"
	if name != "" {
		who = record.Printable(name)
	}
	under := ""
	if t := sum.rc.Tier; t != "" {
		under = ", under " + levelName(backend.Tier(t)) + " protection"
	}
	counts := []string{
		fmt.Sprintf("Refused %d %s", sum.rc.Refusals.Total, pluralWord(sum.rc.Refusals.Total, "action", "actions")),
		fmt.Sprintf("asked you %d %s", sum.rc.Asks.Asked, pluralWord(sum.rc.Asks.Asked, "time", "times")),
	}
	if sum.rc.Files.Recorded {
		n := len(sum.rc.Files.Written)
		counts = append(counts, fmt.Sprintf("wrote %d %s", n, pluralWord(n, "file", "files")))
	}
	counts = append(counts, "record verified")
	more := "Details: tego receipt " + session
	if limit {
		more = "Details, and what " + levelName(backend.Tier(sum.rc.Tier)) + " does not count: tego receipt " + session
	}
	// Broken at its words in a narrow terminal, as the summary is (fitTerminal), so no line is cut in the middle of one.
	_, _ = io.WriteString(stderr, fitTerminal(stderr, fmt.Sprintf("\n  ✓ Run finished: %s exited normally (code 0)%s.\n      %s\n      %s\n",
		who, under, strings.Join(counts, " · "), more)))
	return true
}

// calm reports whether the run ended so ordinarily that its closing lines are the three plain ones: a complete, verified
// record, an ordinary exit with code 0, no budget end, and nothing to disclose beyond the tier's declared blind spot
// (the record does not list reads at Basic protection). limit says that blind spot is present, so the closing lines name it.
// Everything else a disclosure can hold (a refusal counted under another name, a /dev/null refusal, a record gap that is
// not the tier's own, reads that were not recorded for another reason) keeps the full summary.
func (s *endSummary) calm() (limit, ok bool) {
	if s.err != nil || s.rc == nil || s.chain != "chain verified" || s.recordOff || s.how != "" || s.uncounted != nil ||
		!s.rc.Ended || s.rc.EndReason != record.RunEndExit || s.rc.ExitCode == nil || *s.rc.ExitCode != 0 || s.readsLineShown() != "" {
		return false, false
	}
	if sameFileLines(s.rc) != "" || devNullLine(s.rc) != "" {
		return false, false
	}
	for _, g := range s.rc.Coverage.Gaps {
		switch {
		case g.Field == "record" && g.DeclaredTierLimit():
			limit = true
		case g.Field == "record" || g.Field == "refusals":
			return false, false
		}
	}
	return limit, true
}

// stderrIsTerminal reports whether standard error is a terminal; tests replace it.
var stderrIsTerminal = func() bool {
	tty := false
	_ = sys.FileDo(os.Stderr, func(fd int) error {
		_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		tty = err == nil
		return nil
	})
	return tty
}

// runMinted is when run id was minted: its time36 field, the UnixNano in base 36; zero when id is no run id.
func runMinted(id string) time.Time {
	if !ledger.IsRunID(id) {
		return time.Time{}
	}
	n, err := strconv.ParseInt(id[runHostLen:runHostLen+13], 36, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// shortAge is d as a person reads an age in a table: 45s, 12m, 5h, 3d.
func shortAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
