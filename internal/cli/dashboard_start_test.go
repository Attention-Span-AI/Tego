// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/handoff"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// managerStandIn puts a user manager on PATH that holds the dashboard's one transient unit, as systemd does. The unit's
// state is a file in the folder it returns: active while the unit runs (it holds the unit's description), failed after it
// failed. systemd-run refuses a
// name that is taken, makes the unit active and runs body as the unit, in that folder; `systemctl stop` removes active,
// and a body that means to run as long as its unit waits for that. calls is the file every call is written to, but for
// systemd-run --help, which body answers.
func managerStandIn(t *testing.T, body string) (dir, calls string) {
	t.Helper()
	dir = t.TempDir()
	calls = filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"systemctl": `echo "$*" >> calls
fragment=/run/user/1000/systemd/transient/tego-dashboard.service
case "$*" in
*" show "*)
	if [ -e active ]; then printf 'ActiveState=active\nSubState=running\nFragmentPath=%s\nDescription=%s\n' $fragment "$(cat active)"
	elif [ -e failed ]; then printf 'ActiveState=failed\nSubState=failed\nFragmentPath=%s\n' $fragment
	else printf 'ActiveState=inactive\nSubState=dead\nFragmentPath=\n'; fi ;;
*" reset-failed "*) rm -f failed ;;
*" stop "*) rm -f active ;;
*is-failed*) if [ -e failed ]; then echo failed; else echo inactive; exit 1; fi ;;
*is-active*) if [ -e active ]; then echo active; else echo inactive; exit 3; fi ;;
esac
exit 0
`,
		"systemd-run": `if [ "$1" != --help ]; then
	echo "systemd-run $*" >> calls
	if [ -e failed ] || [ -e active ]; then
		echo "Failed to start transient service unit: Unit tego-dashboard.service was already loaded or has a fragment file." >&2
		exit 1
	fi
	for a; do case $a in --description=*) printf '%s\n' "${a#*=}" > active.$$ ;; esac; done
	mv active.$$ active
fi
` + body,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\ncd '"+dir+"' || exit 1\n"+text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return dir, calls
}

// whileActive ends a unit's body: it runs until its unit is stopped, or the test's folder is gone.
const whileActive = "while [ -e active ]; do sleep 0.05; done\n"

// dashboardHome is a home whose folders the guide accepts.
func dashboardHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	return home
}

// standInClock is the clock of the dashboard's waits. Each look (250 ms) passes at once and moves it on; at runs once the
// clock has reached a time.
type standInClock struct {
	mu    sync.Mutex
	now   time.Duration
	waits []clockWait
	at    []clockEvent
}

type clockWait struct {
	due time.Duration
	c   chan time.Time
}

type clockEvent struct {
	due time.Duration
	do  func()
}

func useStandInClock(t *testing.T, at ...clockEvent) *standInClock {
	t.Helper()
	c := &standInClock{at: at}
	prev := dashboardAfter
	t.Cleanup(func() { dashboardAfter = prev })
	dashboardAfter = c.after
	return c
}

func (c *standInClock) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	if d != 250*time.Millisecond {
		c.waits = append(c.waits, clockWait{c.now + d, ch})
		c.mu.Unlock()
		return ch
	}
	c.now += d
	c.waits = slices.DeleteFunc(c.waits, func(w clockWait) bool {
		if w.due > c.now {
			return false
		}
		w.c <- time.Time{}
		return true
	})
	var due []func()
	c.at = slices.DeleteFunc(c.at, func(e clockEvent) bool {
		if e.due > c.now {
			return false
		}
		due = append(due, e.do)
		return true
	})
	c.mu.Unlock()
	for _, do := range due {
		do()
	}
	ch <- time.Time{}
	return ch
}

// screen is what a test's person sees, read while it is written.
type screen struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDashboardOfASlowMachineStarts: a unit that takes a minute to print its link is a slow start and no failure. The
// person is told once, after a few seconds, that it goes on and how to leave it.
func TestDashboardOfASlowMachineStarts(t *testing.T) {
	link := dashboardStandIn(t).URL + "/?t=0123abcd"
	dir, _ := managerStandIn(t, "until [ -e minute ]; do [ -e active ] || exit 1; sleep 0.01; done\nprintf '%s\\n' '"+link+"'\n"+whileActive)
	var out screen
	useStandInClock(t,
		clockEvent{5 * time.Second, func() {
			testutil.Eventually(t, func() bool { return strings.Contains(out.String(), "still starting") }, "the line that the start goes on")
		}},
		clockEvent{time.Minute, func() { touch(t, filepath.Join(dir, "minute")) }})
	if got := guideDashboard(context.Background(), dashboardHome(t), &out); got != link {
		t.Fatalf("link %q, want %q\n%s", got, link, out.String())
	}
	if n := strings.Count(out.String(), "still starting"); n != 1 || !strings.Contains(out.String(), "Ctrl-C leaves it") {
		t.Errorf("the wait was told %d times:\n%s", n, out.String())
	}
}

// TestDashboardThatEndsIsNotStarted: a unit that ends before its link, failed or not, is the one thing that says "didn't
// start", and the reason is on the screen: the log's last lines, its sign-in token hidden. The clock stands still: the
// unit's end is what ends the wait.
func TestDashboardThatEndsIsNotStarted(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	for name, end := range map[string]string{
		"failed": "mv active failed\nexit 125\n",
		"ended":  "rm active\nexit 0\n",
	} {
		t.Run(name, func(t *testing.T) {
			onFixture(t, "fresh")
			bus := stockDebian()
			bus.Bus = true
			fakeUserBus(t, bus)
			prev := dashboardAfter
			t.Cleanup(func() { dashboardAfter = prev })
			dashboardAfter = func(time.Duration) <-chan time.Time { return nil }
			managerStandIn(t, "echo 'Tego dashboard: http://127.0.0.1:1/?t="+token+"'\necho 'tego serve: the ledger folder is not yours'\n"+end)
			code, out, errs := run(t, "dashboard")
			if code != identity.ExitError || !strings.Contains(out, "The dashboard didn't start. Its log: ~/.tego/dashboard.log") {
				t.Fatalf("exit %d:\n%s%s", code, out, errs)
			}
			if !strings.Contains(out, "the ledger folder is not yours") || !strings.Contains(out, "t=(hidden)") || strings.Contains(out+errs, token) {
				t.Errorf("the log's last lines are not on the screen, or the token is:\n%s%s", out, errs)
			}
		})
	}
}

// TestDashboardStoppedWhileItStartsIsSaidToBe: a unit another terminal stops while this one waits for its link ended,
// but did not fail: the person is told it was stopped, whether the dashboard had said so or was stopped before it could
// say anything. A unit that failed without a word still did not start.
func TestDashboardStoppedWhileItStartsIsSaidToBe(t *testing.T) {
	const stopped, failed = "The dashboard was stopped while it was starting", "The dashboard didn't start"
	for name, c := range map[string]struct{ body, want, not string }{
		"it says so": {"echo 'Tego dashboard: http://127.0.0.1:1/?t=0123abcd'\necho '" +
			strings.TrimSpace(handoff.StoppedLine) + "'\nrm active\n", stopped, failed},
		"before a word": {"rm active\n", stopped, failed},
		"failed mute":   {"mv active failed\nexit 1\n", failed, stopped},
	} {
		t.Run(name, func(t *testing.T) {
			onFixture(t, "fresh")
			bus := stockDebian()
			bus.Bus = true
			fakeUserBus(t, bus)
			prev := dashboardAfter
			t.Cleanup(func() { dashboardAfter = prev })
			dashboardAfter = func(time.Duration) <-chan time.Time { return nil }
			managerStandIn(t, c.body)
			code, out, errs := run(t, "dashboard")
			if code != identity.ExitError || !strings.Contains(out, c.want) || strings.Contains(out, c.not) {
				t.Errorf("exit %d, want %q and not %q:\n%s%s", code, c.want, c.not, out, errs)
			}
		})
	}
}

// TestDashboardThatHangsIsLeftWithCtrlC: a unit that runs and never gives its link is waited for, an hour here, until the
// person leaves; its unit is then stopped, and nothing says that it failed.
func TestDashboardThatHangsIsLeftWithCtrlC(t *testing.T) {
	onFixture(t, "fresh")
	bus := stockDebian()
	bus.Bus = true
	fakeUserBus(t, bus)
	dir, calls := managerStandIn(t, whileActive)
	ctx, ctrlC := context.WithCancel(context.Background())
	defer ctrlC()
	var out screen
	clock := useStandInClock(t,
		clockEvent{5 * time.Second, func() {
			testutil.Eventually(t, func() bool { return strings.Contains(out.String(), "still starting") }, "the line that the start goes on")
		}},
		clockEvent{time.Hour, ctrlC})
	code := runDashboard(ctx, &out, io.Discard)
	if clock.now < time.Hour {
		t.Fatalf("the wait ended by itself after %s:\n%s", clock.now, out.String())
	}
	if code != identity.ExitFinding || !strings.Contains(out.String(), "Stopped.") || strings.Contains(out.String(), "didn't start") {
		t.Errorf("exit %d:\n%s", code, out.String())
	}
	all := callsOf(t, calls)
	start := slices.IndexFunc(all, func(c string) bool { return strings.HasPrefix(c, "systemd-run") })
	if start < 0 || !slices.ContainsFunc(all[start:], func(c string) bool { return strings.Contains(c, " stop ") }) {
		t.Errorf("the half-started unit was not stopped: %q", all)
	}
	if _, err := os.Stat(filepath.Join(dir, "active")); err == nil {
		t.Error("the half-started unit still runs")
	}
}

// TestCtrlCSaysWhatItLeavesBehind: when the manager does not take the stop, the person is told that the unit may still
// come up, and the command that stops it.
func TestCtrlCSaysWhatItLeavesBehind(t *testing.T) {
	dir, _ := managerStandIn(t, whileActive)
	stand := filepath.Join(dir, "bin", "systemctl")
	text, err := os.ReadFile(stand)
	if err != nil {
		t.Fatal(err)
	}
	refuses := strings.Replace(string(text), `*" stop "*) rm -f active ;;`, `*" stop "*) exit 1 ;;`, 1)
	if err := os.WriteFile(stand, []byte(refuses), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, ctrlC := context.WithCancel(context.Background())
	defer ctrlC()
	useStandInClock(t, clockEvent{time.Second, ctrlC})
	var out screen
	if got := guideDashboard(ctx, dashboardHome(t), &out); got != "" {
		t.Fatalf("link %q", got)
	}
	if !strings.Contains(out.String(), "tego dashboard --stop") {
		t.Errorf("what is left is not said:\n%s", out.String())
	}
}

// TestBusyDashboardIsNotTakenForAMissingOne: a dashboard whose answer takes long (here longer than any fixed probe) is
// reused while its unit runs: a second one would sign its open tabs out.
func TestBusyDashboardIsNotTakenForAMissingOne(t *testing.T) {
	real := dashboardStandIn(t)
	release := make(chan struct{})
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		resp, err := http.Get(real.URL + "/_tego/identity?challenge=" + url.QueryEscape(r.URL.Query().Get("challenge")))
		if err != nil {
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(busy.Close)
	home := dashboardHome(t)
	if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := busy.URL + "/?t=0123abcd"
	startedBy(t, home, thisProgramFile(t), "Tego dashboard: "+link+"\n")
	dir, calls := managerStandIn(t, "echo a second dashboard\n")
	touch(t, filepath.Join(dir, "active"))
	prev := dashboardAfter
	t.Cleanup(func() { dashboardAfter = prev })
	var once sync.Once
	looks := 0
	dashboardAfter = func(d time.Duration) <-chan time.Time {
		if d == 250*time.Millisecond {
			if looks++; looks == 3 {
				once.Do(func() { close(release) })
			}
		}
		return time.After(min(d, 20*time.Millisecond))
	}
	if got := guideDashboard(context.Background(), home, io.Discard); got != link {
		t.Fatalf("link %q, want the running dashboard's %q", got, link)
	}
	if all := callsOf(t, calls); slices.ContainsFunc(all, func(c string) bool {
		return strings.HasPrefix(c, "systemd-run") || strings.Contains(c, " stop ")
	}) {
		t.Errorf("the running dashboard was replaced: %q", all)
	}
}

// TestSilentListenerIsNoDashboard: with the dashboard's unit ended, a program that took its old port and never answers
// holds nothing up: a new dashboard starts.
func TestSilentListenerIsNoDashboard(t *testing.T) {
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(silent.Close)
	link := dashboardStandIn(t).URL + "/?t=0123abcd"
	home := dashboardHome(t)
	if err := os.Mkdir(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	startedBy(t, home, thisProgramFile(t), "Tego dashboard: "+silent.URL+"/?t=0123abcd\n")
	managerStandIn(t, "printf '%s\\n' '"+link+"'\n"+whileActive)
	if got := guideDashboard(context.Background(), home, io.Discard); got != link {
		t.Fatalf("link %q, want a new dashboard's %q", got, link)
	}
}

// TestDashboardStartAsksOnlyWhatItNeeds: on a machine with no dashboard the start is two processes: one question about
// the unit and the start itself. Each further one makes a busy machine's start longer.
func TestDashboardStartAsksOnlyWhatItNeeds(t *testing.T) {
	link := dashboardStandIn(t).URL + "/?t=0123abcd"
	_, calls := managerStandIn(t, "printf '%s\\n' '"+link+"'\n"+whileActive)
	if got := guideDashboard(context.Background(), dashboardHome(t), io.Discard); got != link {
		t.Fatalf("link %q", got)
	}
	all := callsOf(t, calls)
	if len(all) != 2 || !strings.Contains(all[0], " show ") || !strings.HasPrefix(all[1], "systemd-run") {
		t.Errorf("the start's processes: %q", all)
	}
}
