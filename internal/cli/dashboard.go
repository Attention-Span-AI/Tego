// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/handoff"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func init() { register(cmdDashboard) }

// cmdDashboard is `tego dashboard`: the one dashboard, a user unit that tego setup starts too. One already running is
// offered first (open it, or start a new one, which signs out its tabs); with no terminal it is reused. On a Mac
// (including legacy TEGO_ON_MAC), the host command opens its link. On Windows the link is never printed: from
// Windows its 127.0.0.1 address reaches WSL's own forwarding, which the dashboard refuses; the Windows tego command
// opens the dashboard through its relay instead (docs/adr/0123-dashboard-threat-model.md, "A browser on Windows"),
// and a shell inside Tego's Linux is told to run it there. In a WSL distribution of the person's own there is no such
// command: the link is printed, and that only a browser inside that Linux opens it. In the shell the Mac command opens
// (TEGO_MAC_SHELL=1) the link is printed and the person is told to run the Mac command. On Linux the link is printed.
// shortcut: no browser is opened on Linux; tego serve --open does that for a dashboard of its own.
func cmdDashboard() Command {
	var stop bool
	return Command{
		Name:    "dashboard",
		Summary: "open the dashboard in your browser",
		Usage:   "[--stop]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&stop, "stop", false, "stop the dashboard (on Windows the same words stop the relay too)")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego dashboard: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if dashboardEUID() == 0 {
				message(stderr, "", 0, 0, "tego dashboard: the dashboard runs as the person it belongs to, not as root: run tego dashboard as that user, without doas or sudo", codeUsage)
				return identity.ExitUsage
			}
			if stop {
				return stopDashboardUnit(ctx, stdout, stderr)
			}
			return runDashboard(ctx, stdout, stderr)
		},
	}
}

// dashboardEUID is the process's effective uid; a variable so a test is root.
var dashboardEUID = os.Geteuid

// runDashboard starts the dashboard, or opens the one that runs, and says where it is.
func runDashboard(ctx context.Context, stdout, stderr io.Writer) int {
	host := setupHost()
	m, cds, err := loadMachine(config.TrustWarn)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		message(stderr, "", 0, 0, "tego dashboard: machine config: "+err.Error(), config.CodeUntrusted)
		return identity.ExitError
	}
	g := newWalk(os.Stdin, stdout, guideInteractive(stdout))
	g.col = colTop
	// shown is how a link is printed here: on Windows not at all (see cmdDashboard).
	shown := func(u string) string {
		if host == hostWindows {
			return ""
		}
		return ": " + u
	}
	u, current := answeringDashboard(ctx, m.Home, g.out)
	if ctx.Err() != nil {
		return dashboardFailed(ctx, g, m.Home)
	}
	// A dashboard that answers needs no start; one that has to be started needs the user's manager and its bus.
	if !(u != "" && current) {
		if p := classifyUserBus(userBusProbe()); p.found() {
			writeUserBusProblem(g, p, true)
			return identity.ExitError
		}
	}
	switch {
	case u != "" && current:
		g.ok("The dashboard is already running" + shown(u))
		if !g.tty {
			break
		}
		pick, err := g.chooseOne("Open it, or start a new one?", []choice{
			{name: "Open it", desc: "Tabs already open stay signed in", recommended: true},
			{name: "Start a new one", desc: "Stops this one; its open tabs are signed out"},
		})
		if err != nil {
			return identity.ExitFinding // left the question: nothing changed
		}
		if pick == 1 {
			if u = restartDashboard(ctx, m.Home, g.out); u == "" {
				return dashboardFailed(ctx, g, m.Home)
			}
			g.ok("Started a new dashboard" + shown(u))
		}
	case u != "":
		if u = restartDashboard(ctx, m.Home, g.out); u == "" {
			return dashboardFailed(ctx, g, m.Home)
		}
		if why := unreadableProgram(); why != "" {
			g.ok("Started the dashboard again: " + why + shown(u))
		} else {
			g.ok("Started the dashboard again, on the updated tego" + shown(u))
		}
	default:
		if u = guideDashboard(ctx, m.Home, g.out); u == "" {
			return dashboardFailed(ctx, g, m.Home)
		}
		g.ok("Started the dashboard" + shown(u))
	}
	switch {
	case host == hostLinux:
		g.line("%s  %sOpen the link above in your browser.%s", colTop, g.dim, g.offEsc)
	case host == hostWSL:
		g.line("%s  %sOpen the link above in a browser %s.%s", colTop, g.dim, insideWSL, g.offEsc)
	case host == hostMac && os.Getenv("TEGO_MAC_SHELL") == "1":
		// The shell the Mac command opens: only the Mac's own tego command opens a browser.
		g.line("%s  %sTo open it in your browser, type exit, then run tego dashboard on your Mac%s", colTop, g.dim, g.offEsc)
	case host == hostWindows && !windowsNative():
		// A shell inside Tego's Linux cannot start a Windows browser.
		g.line("%s  %sTo open it in your browser, type exit, then run tego dashboard in Windows%s", colTop, g.dim, g.offEsc)
	}
	return identity.ExitOK
}

// dashboardSystemctl asks the user's service manager; a variable so a test has a manager of its own.
var dashboardSystemctl = userSystemctl

// stopDashboardUnit is `tego dashboard --stop` on Linux: it stops the dashboard's unit and clears it if it had failed,
// so the next `tego dashboard` starts a new one. It says what it found: running, failed (killed or crashed) or none.
func stopDashboardUnit(ctx context.Context, stdout, stderr io.Writer) int {
	state, _ := dashboardSystemctl(ctx, "is-active", unitDashboard)
	state = strings.TrimSpace(state)
	failedState, _ := dashboardSystemctl(ctx, "is-failed", unitDashboard)
	wasFailed := strings.TrimSpace(failedState) == "failed"
	if out, err := dashboardSystemctl(ctx, "stop", unitDashboard); err != nil {
		low := strings.ToLower(out)
		if !strings.Contains(low, "not loaded") && !strings.Contains(low, "not found") {
			message(stderr, "", 0, 0, "tego dashboard --stop: systemctl --user stop "+unitDashboard+": "+oneLine(out), codeIO)
			return identity.ExitError
		}
	}
	_, _ = dashboardSystemctl(ctx, "reset-failed", unitDashboard)
	switch {
	case state == "active":
		fmt.Fprintln(stdout, "The dashboard is stopped. tego dashboard starts it again.")
	case wasFailed:
		fmt.Fprintln(stdout, "The dashboard had failed (it was killed or crashed); that is cleared. tego dashboard starts it again.")
	default:
		fmt.Fprintln(stdout, "The dashboard was not running.")
	}
	return identity.ExitOK
}

// windowsNative reports whether the Windows tego command ran this command (the guest entry says so), which opens
// the dashboard in the person's browser when it returns.
func windowsNative() bool { return os.Getenv("TEGO_WINDOWS_NATIVE") == "1" }

// restartDashboard stops the running dashboard and starts a new one: with its log emptied, guideDashboard finds no
// dashboard to reuse.
func restartDashboard(ctx context.Context, home string, out io.Writer) string {
	if err := replaceGuideFile(home, ".tego/dashboard.log", nil, 0o600); err != nil {
		return ""
	}
	return guideDashboard(ctx, home, out)
}

// dashboardFailed says that no dashboard was started: the person left the wait (ctx is over), or the dashboard's unit
// ended without one.
func dashboardFailed(ctx context.Context, g *walk, home string) int {
	if ctx.Err() != nil {
		g.bad("Stopped. To start the dashboard, type: tego dashboard")
		return identity.ExitFinding
	}
	writeDashboardFailure(ctx, g, home, g.bad)
	return identity.ExitError
}

// writeDashboardFailure says that the dashboard did not start and shows its log's last lines, sign-in links hidden, so
// the reason is on the screen: on a Mac and in Windows the log itself is inside Tego's Linux. A start that somebody
// stopped is said to be one, with no log.
func writeDashboardFailure(ctx context.Context, g *walk, home string, say func(string)) {
	if dashboardWasStopped(ctx, home) {
		say("The dashboard was stopped while it was starting (tego dashboard --stop, or a stop of its service). To start it, type: tego dashboard")
		return
	}
	if windowsNative() {
		say(`The dashboard didn't start. Its log is inside Tego's Linux; to read it, run: tego shell -c "tail -n 40 ~/.tego/dashboard.log"`)
	} else {
		say("The dashboard didn't start. Its log: " + tildeHome(dashboardLog(home), home))
	}
	for _, l := range dashboardLogTail(home, dashboardLogLines) {
		g.detail("  " + l)
	}
	if dashboardPortTaken(home) {
		// A start on a free port was tried after the usual one was found taken (startDashboardOnFreePort): both failed.
		g.detail("Port 8484 is in use, most likely by another account's dashboard, and a free port did not work either: the log shows why. To try again, type: tego dashboard")
	}
}

// dashboardWasStopped says that a start ended without a dashboard because it was told to stop. The dashboard says so as
// it ends (handoff.StoppedLine). One stopped before it handled signals says nothing: its log is empty and its unit
// ended cleanly, where a program that fails leaves words or a failed unit.
func dashboardWasStopped(ctx context.Context, home string) bool {
	log, err := readGuideFile(home, ".tego/dashboard.log")
	switch {
	case err != nil:
		return false
	case bytes.Contains(log, []byte(handoff.StoppedLine)):
		return true
	case len(log) != 0:
		return false
	}
	unit := dashboardUnitState(ctx)
	return unit.known && unit.active == "inactive"
}

// dashboardPortTaken says the dashboard's log holds the listen error for a port that is taken.
func dashboardPortTaken(home string) bool {
	b, err := readGuideFile(home, ".tego/dashboard.log")
	return err == nil && portTakenIn(b)
}

func portTakenIn(log []byte) bool { return bytes.Contains(log, []byte("address already in use")) }

// dashboardLogLines is how many of the log's last lines a person is shown when the dashboard did not start.
const dashboardLogLines = 6

// dashboardLogTail is the last n non-empty lines of the dashboard's log, each at most 160 characters with control
// characters removed, and with the dashboard's sign-in token hidden wherever it appears (a link, or any "t=<token>"):
// the token signs a browser in, so it is never printed. An unreadable or empty log gives none.
func dashboardLogTail(home string, n int) []string {
	b, err := readGuideFile(home, ".tego/dashboard.log")
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return -1 // strings.Map drops the rune: not an exit code (I9)
			}
			return r
		}, l)
		if l = strings.TrimSpace(logToken.ReplaceAllString(l, "${1}t=(hidden)")); l == "" {
			continue
		}
		if r := []rune(l); len(r) > 160 {
			l = string(r[:160]) + "…"
		}
		out = append(out, l)
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

// logToken is a sign-in token in a line of the dashboard's log: the value of a t= parameter, in a link (?t=, &t=), at the
// start of a line, after a space, a comma, a semicolon or in a fragment (#t=).
var logToken = regexp.MustCompile(`(^|[?&#\s,;])t=[0-9A-Za-z._~-]+`)

// dashboardLink is the sign-in link tego serve prints when it starts.
var dashboardLink = regexp.MustCompile(`http://(127\.0\.0\.1:[0-9]+)/\?t=[0-9a-f]+`)

// dashboardLog is where tego setup's dashboard writes what tego serve prints.
func dashboardLog(home string) string { return filepath.Join(home, ".tego", "dashboard.log") }

// answeringDashboard is the link of the dashboard tego setup left running, "" when none answers at its address, and whether
// it runs the program a dashboard started now would run. That is decided by content: the log carries the SHA-256 of
// the bytes the dashboard runs (written by the dashboard itself from /proc/self/exe, handoff.ProgramLine), and the
// program tego would start is tego-control with the hash this build pinned. The same bytes are the same program
// whatever the inode, the memfd the handoff copied them into or the modification time; the file attributes the earlier
// identity compared (device, inode, size, times) named another memfd on every launch, so it never matched. A log with no such
// line is from a tego before it, so not this one. The listener must prove possession of the private sign-in token
// before a link is reused or printed. A listener that stays silent is waited for while the dashboard's unit runs, and
// out is told: a busy dashboard is no missing one, and starting another would sign its tabs out.
func answeringDashboard(ctx context.Context, home string, out io.Writer) (string, bool) {
	return loggedDashboard(home, func(link string) bool { return answersWhileItRuns(ctx, link, out) })
}

// answersWhileItRuns asks the listener at link for the dashboard's proof. A silent one may be the dashboard on a busy
// machine or another program on its old port: the state of the dashboard's unit tells.
func answersWhileItRuns(ctx context.Context, link string, out io.Writer) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends a question still open
	answered := make(chan bool, 1)
	go func() { answered <- probeDashboard(ctx, link) }()
	select {
	case ok := <-answered:
		return ok
	case <-dashboardAfter(dashboardPrompt):
	}
	_, done := sayWhenLong(out, dashboardNoAnswerYet)
	defer done()
	for dashboardUnitState(ctx).runs() {
		select {
		case ok := <-answered:
			return ok
		case <-dashboardAfter(dashboardLook):
		}
	}
	return false
}

// dashboardWithin is answeringDashboard with a time limit on the proof and no question to the unit: the Windows relay's
// Linux end, which checks a dashboard already serving pages at new streams (dashboard_relay.go).
func dashboardWithin(home string, limit time.Duration) (string, bool) {
	return loggedDashboard(home, func(link string) bool {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		return probeDashboard(ctx, link)
	})
}

// dashboardAddress is the address, without a page or the sign-in token, at which this account's dashboard answers now, ""
// when none does. The link comes from the dashboard's own log, so it has the right port where another account holds 8484.
func dashboardAddress(home string) string {
	link, _ := dashboardWithin(home, dashboardLook)
	u, err := url.Parse(link)
	if link == "" || err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// loggedDashboard is the link in the dashboard's log when proven says the dashboard answers there, and whether that
// dashboard runs the program one started now would run (answeringDashboard).
func loggedDashboard(home string, proven func(link string) bool) (string, bool) {
	b, err := readGuideFile(home, ".tego/dashboard.log")
	if err != nil {
		return "", false
	}
	m := dashboardLink.FindSubmatch(b)
	if m == nil {
		return "", false
	}
	if !proven(string(m[0])) {
		return "", false
	}
	// A program that cannot be named is no proof: the dashboard is not reused unchecked.
	want, ok := thisProgram()
	started, recorded := handoff.RecordedProgram(b)
	return string(m[0]), ok && recorded && started == want
}

// unreadableProgram says why a dashboard that answers is not reused when the program a new one would run cannot be
// named, else "".
func unreadableProgram() string {
	if _, ok := thisProgram(); ok {
		return ""
	}
	return "this tego has no pinned tego-control to compare the running dashboard with"
}

// thisProgram is the SHA-256 of the program a dashboard started now would run: tego-control, whose bytes the handoff
// verifies against the hash this build pinned before it runs anything. When this build pins none (it hands off
// nothing) the dashboard is not reused (unreadableProgram says why). A variable so a test names another program.
var thisProgram = handoff.PinnedSum

// probeDashboard sends a fresh challenge, never the sign-in token, to a listener that has not yet been trusted, and
// waits for the answer until ctx ends.
func probeDashboard(ctx context.Context, link string) bool {
	_, _, scope, err := dashboardConfiguration()
	if err != nil {
		return false
	}
	u, err := url.Parse(link)
	if err != nil {
		return false
	}
	token := u.Query().Get("t")
	if token == "" {
		return false
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false
	}
	challenge := hex.EncodeToString(nonce[:])
	u.Path, u.RawQuery = "/_tego/identity", "challenge="+challenge
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("dashboard probe redirects are refused") }}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	proof, err := io.ReadAll(io.LimitReader(resp.Body, 257))
	if err != nil || len(proof) != 64 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write([]byte("tego-dashboard-v1\n" + challenge + "\n" + scope))
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal(proof, []byte(expected))
}

// dashboardConfiguration names the shell's intended ledger and loaded effective machine configuration.
// It is passed to the unit and authenticated in the reuse probe, so the user manager cannot select a different one.
func dashboardConfiguration() (root, file, scope string, err error) {
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return "", "", "", err
	}
	if !m.BaselineKnown() {
		return "", "", "", errors.New("cannot authenticate dashboard configuration: a machine configuration layer is unknown; fix the configuration before opening its link")
	}
	root, err = ledgerRootOf(m)
	if err != nil {
		return "", "", "", err
	}
	file = os.Getenv(config.EnvConfigVar)
	if file != "" {
		file, err = filepath.Abs(file)
		if err != nil {
			return "", "", "", err
		}

	}
	root, scope, err = setup.DashboardScope(m, root)
	return root, file, scope, err
}
