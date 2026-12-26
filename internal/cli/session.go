// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// sessionRuns is the ids of the runs under root that the session name ref names: each id ends with the name's last
// four characters and its agent is the name's agent. A root that is not there holds none.
func sessionRuns(ref, root string) ([]string, error) {
	name, end, ok := sessionShape(ref)
	if !ok {
		return nil, nil
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var found []string
	for _, e := range entries {
		id := e.Name()
		if !e.IsDir() || !ledger.IsRunID(id) || !strings.HasSuffix(id, end) {
			continue
		}
		if a := sessionAgent(filepath.Join(root, id), id); a == name {
			found = append(found, id)
		}
	}
	return found, nil
}

// sessionRun is the id of the one run under root that the session name ref names. With two sessions of one name it
// is none: the run ids tell them apart.
func sessionRun(ref, root string) (string, bool) {
	ids, err := sessionRuns(ref, root)
	if err != nil || len(ids) != 1 {
		return "", false
	}
	return ids[0], true
}

// sessionRefusal is err, unless ref is a session's name that no run id begins or ends with, so that err only says it
// is not a run id: then the answer is that no session has the name, or that more than one has. A root that cannot be
// listed keeps err.
func sessionRefusal(ref, root string, err error) error {
	if _, _, ok := sessionShape(ref); !ok || runAbbrevShaped(ref) || !errors.Is(err, errBadRunID) {
		return err
	}
	ids, listErr := sessionRuns(ref, root)
	switch {
	case listErr != nil || len(ids) == 1:
		return err
	case len(ids) > 1:
		return fmt.Errorf("%q %w under %s: %s; give the run's id", ref, errAmbiguousRun, root, strings.Join(ids, ", "))
	}
	return fmt.Errorf("%w %q; %s", errNoSession, ref, listSessionsHint)
}

// listSessionsHint is the next step of a session's name that names no session.
const listSessionsHint = "tego session list shows the names"

// saidByName is stdout for a command that was given a session's name: a line that leads with the run id leads with the
// name, and so does the command a line says to type. A run named any other way keeps its id.
func saidByName(stdout io.Writer, ref, root, run string) io.Writer {
	if id, ok := sessionRun(ref, root); !ok || id != run {
		return stdout
	}
	return nameWriter{w: stdout, run: run, name: ref}
}

// nameWriter is saidByName's writer. It takes each line in one Write, as fmt.Fprintf gives it.
type nameWriter struct {
	w         io.Writer
	run, name string
}

func (n nameWriter) Write(p []byte) (int, error) {
	line := string(p)
	if rest, ok := strings.CutPrefix(line, n.run+":"); ok {
		line = n.name + ":" + rest
	}
	for _, typed := range []string{"tego session resume ", "tego session stop "} {
		line = strings.ReplaceAll(line, typed+n.run, typed+n.name)
	}
	if _, err := io.WriteString(n.w, line); err != nil {
		return 0, err
	}
	return len(p), nil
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
			where := quiet.dashboard
			switch {
			case quiet.windows:
				// Inside Tego's Linux on a Windows PC the link reaches WSL's own forwarding, which the dashboard refuses;
				// the Windows tego command opens the dashboard through its relay (ADR 0123).
				where = "open it with: tego dashboard (from Windows)"
			case where == "":
				where = dashboardWords(setupHost())
			default:
				where += "/runs/" + string(s.ID)
				if quiet.wsl {
					where += " (in a browser inside this Linux)"
				}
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
	// dashboard is where this account's dashboard answers, as http://127.0.0.1:8484, "" when none runs: a link to it would
	// then lead nowhere, so the line gives the command that starts it.
	dashboard string
	// windows is a run in Tego's Linux on a Windows PC, where the dashboard's loopback link does not work from a
	// Windows browser. wsl is one in a WSL distribution of the person's own, where that link works from a browser in it.
	windows, wsl bool
}

// quietRun is the runTerminal of a run, nil when it prints what it always has.
func quietRun(o runOptions, m *config.Machine, src *record.ContractSource, stderr io.Writer) *runTerminal {
	if ow, ok := stderr.(*outputWriter); !ok || ow.dst != os.Stderr {
		return nil // a test's buffer, or a command run inside another
	}
	if o.cmd != "" || o.verbose || !stderrIsTerminal() {
		return nil
	}
	host := setupHost()
	q := &runTerminal{windows: host == hostWindows, wsl: host == hostWSL}
	if !q.windows {
		q.dashboard = dashboardAddress(m.Home)
	}
	if src != nil && src.Path != "" {
		q.rules = " · rules " + record.Printable(tildeHome(src.Path, m.Home))
	}
	return q
}

// chosenRulesLine is the line tego setup writes into the rules files it makes (withRulesLine).
// The marker of rules files written before tego start was retired is read too: those files keep their line.
var chosenRulesLine = regexp.MustCompile(`(?m)^# Chosen in tego (?:start|setup): (.+)$`)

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
		under = ", under " + backend.LevelName(backend.Tier(t)) + " protection"
	}
	counts := []string{
		fmt.Sprintf("Refused %d %s", sum.rc.Refusals.Total, pluralWord(sum.rc.Refusals.Total, "action", "actions")),
		fmt.Sprintf("asked you %d %s", sum.rc.Asks.OfAPerson(), pluralWord(sum.rc.Asks.OfAPerson(), "time", "times")),
	}
	if sum.rc.Files.Recorded {
		counts = append(counts, "wrote "+sum.rc.WroteWords())
	}
	counts = append(counts, "record verified")
	more := "Details: tego receipt " + session
	if limit {
		more = "Details, and what " + backend.LevelName(backend.Tier(sum.rc.Tier)) + " does not count: tego receipt " + session
	}
	shown := strings.Join(counts, " · ")
	// A run whose agent was given no reason file (a root launcher's) lost nothing, and the lines say what it lacked.
	if note := sum.rc.ReasonUnavailableNote(); note != "" {
		shown += "\n      " + record.Printable(note)
	}
	// Broken at its words in a narrow terminal, as the summary is (fitTerminal), so no line is cut in the middle of one.
	_, _ = io.WriteString(stderr, fitTerminal(stderr, fmt.Sprintf("\n  ✓ Run finished: %s exited normally (code 0)%s.\n      %s\n      %s\n",
		who, under, shown, more)))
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
var stderrIsTerminal = func() bool { return isTerminalFile(os.Stderr) }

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
