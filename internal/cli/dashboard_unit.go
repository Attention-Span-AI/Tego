// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/proc"
)

// The start of the dashboard is decided by what its unit says and never by a clock: a machine under load takes as long
// as it takes. A wait here ends with the link, with the unit's end, or with Ctrl-C; the times below only say how often
// to look and when to tell the person that the wait goes on.
const (
	dashboardLook     = 250 * time.Millisecond // between two looks at the log, or two questions about the unit
	dashboardSayAfter = 4 * time.Second        // the wait is told once it has lasted this long
	dashboardPrompt   = 300 * time.Millisecond // a running dashboard answers sooner; a later answer is asked of its unit
	dashboardLeave    = 5 * time.Second        // after Ctrl-C: how long asking for the unit and handing over its stop may take
)

// dashboardAfter is the clock of these waits; a variable so a test has its own.
var dashboardAfter = time.After

const (
	dashboardStillStarting = "The dashboard is still starting; a busy machine takes longer. Ctrl-C leaves it."
	dashboardNoAnswerYet   = "The dashboard is running but does not answer yet; a busy machine takes longer. Ctrl-C leaves it; tego dashboard --stop ends it."
	dashboardLeftStarting  = "The dashboard may still come up. To stop it, type: tego dashboard --stop"
	dashboardLeftToOther   = "The dashboard was started again meanwhile and is left running. To stop it, type: tego dashboard --stop"
)

// askUserManager runs one systemctl --user command and returns what it printed. It has no time limit: systemctl ends by
// itself, when the manager has answered, when the job is done, or when the bus gives the call up.
func askUserManager(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer
	c := proc.Command("systemctl", append([]string{"--user"}, args...)...)
	c.Stdout, c.Stderr = &out, &out
	err := runGuideCommand(ctx, c)
	return out.String(), err
}

// unitState is what the user's service manager says of a unit.
type unitState struct {
	known    bool   // the manager answered
	active   string // ActiveState: active, activating, inactive, failed, ...
	sub      string // SubState
	fragment string // the unit file; "" when no unit of the name is loaded
	mark     string // Description: of a unit Tego made, the mark of its start (newDashboardMark)
	life     string // InvocationID: another one each time the unit starts
}

// newDashboardMark is the description one start gives the unit it makes. Two terminals may start the dashboard at once,
// the second in place of the first under the same name: the mark says whose the unit is.
func newDashboardMark() string { return "Tego dashboard, start " + rand.Text()[:12] }

// dashboardUnitState asks the manager about the dashboard's unit, in one call.
func dashboardUnitState(ctx context.Context) unitState {
	out, err := askUserManager(ctx, "show", "--property=ActiveState,SubState,FragmentPath,Description,InvocationID", unitDashboard)
	if err != nil {
		return unitState{}
	}
	var s unitState
	for _, l := range strings.Split(out, "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(l), "="); k {
		case "ActiveState":
			s.active, s.known = v, v != ""
		case "SubState":
			s.sub = v
		case "FragmentPath":
			s.fragment = v
		case "Description":
			s.mark = v
		case "InvocationID":
			s.life = v
		}
	}
	return s
}

// runs says whether the unit is up or on its way up or down. A declared unit that waits to be started again after a
// failure (auto-restart) has ended: its next start fails the same way.
func (s unitState) runs() bool {
	return s.known && s.active != "inactive" && s.active != "failed" && !strings.HasPrefix(s.sub, "auto-restart")
}

// clearDashboardUnit makes room for a new transient unit of the dashboard's name, from the state was: it stops one that
// runs and clears one that failed (a dashboard killed by SIGKILL or the kernel's memory killer stays loaded as failed),
// since systemd refuses a second unit of a loaded name. It then waits until the name is free: the client of the
// dashboard that ended holds the unit until it has seen the end. A fresh machine needs none of it. False means the old
// unit still runs.
func clearDashboardUnit(ctx context.Context, was unitState) bool {
	if was.known && !was.runs() && was.active != "failed" && was.fragment == "" {
		return true
	}
	if !was.known || was.runs() {
		_, _ = askUserManager(ctx, "stop", unitDashboard)
	}
	if was.active != "inactive" {
		_, _ = askUserManager(ctx, "reset-failed", unitDashboard)
	}
	for {
		switch s := dashboardUnitState(ctx); {
		case s.runs():
			return false
		case !s.known, s.active == "failed", s.fragment == "":
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-dashboardAfter(dashboardLook):
		}
	}
}

// awaitDashboard waits for the dashboard just started and returns its link, or "" when its unit ended first or ctx did.
// log is the file this start's unit writes to, nil for a declared unit, whose log is read by its name. client is closed
// when the systemd-run that started the unit ends, which it does with the unit; from then on, and for a unit no client
// stands for (nil), the unit's state is asked at each look. own says whether a unit is this start's: when another
// terminal's start has taken the name, the wait goes on for the dashboard that one starts.
//
// The link counts once the dashboard answers its identity question there: it prints the link before the line that names
// its program (handoff.ProgramLine), which the next tego reads, and answers after it.
func awaitDashboard(ctx context.Context, home string, log *os.File, client <-chan struct{}, own func(unitState) bool) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends a question still open
	answered := make(chan bool, 1)
	asked, look, noClient := "", true, client == nil
	for {
		if noClient {
			unit := dashboardUnitState(ctx)
			if !unit.runs() {
				return ""
			}
			if log != nil && !own(unit) {
				if isDashboardLog(home, log) {
					return "" // both starts met in the middle: the other's log is gone from its name, and its link with it
				}
				log = nil
			}
		}
		if ctx.Err() != nil {
			return ""
		}
		if look && asked == "" {
			if link := dashboardLink.Find(readDashboardLog(home, log)); link != nil {
				asked = string(link)
				go func() { answered <- probeDashboard(ctx, string(link)) }()
			}
		}
		look = false
		select {
		case <-ctx.Done():
		case ok := <-answered:
			if ok {
				return asked
			}
			asked = "" // refused: ask again at the next look
		case <-client:
			client, noClient = nil, true
		case <-dashboardAfter(dashboardLook):
			look = true
		}
	}
}

// readDashboardLog is what the dashboard wrote to log, or to the file at the log's name when log is nil.
func readDashboardLog(home string, log *os.File) []byte {
	if log == nil {
		b, _ := readGuideFile(home, ".tego/dashboard.log")
		return b
	}
	b := make([]byte, 64*1024)
	n, _ := log.ReadAt(b, 0) // io.EOF with every read of a short log
	return b[:n]
}

// isDashboardLog says whether log is the file at the log's name: each start puts a new file there.
func isDashboardLog(home string, log *os.File) bool {
	named, err := os.Lstat(dashboardLog(home))
	if err != nil {
		return false
	}
	mine, err := log.Stat()
	return err == nil && os.SameFile(named, mine)
}

// leaveDashboard stops the unit of a start that did not end in a dashboard, so none is left half started. The manager is
// handed the stop and does it by itself; when Ctrl-C ended the wait, a manager that does not take it in time (the person
// has left and is not kept waiting) is told with the command that stops the unit. systemctl stops by name alone, so the
// unit is asked for just before: one that is not own is another terminal's dashboard and is left alone.
func leaveDashboard(ctx context.Context, out io.Writer, own func(unitState) bool) {
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), dashboardLeave)
	defer cancel()
	unit := dashboardUnitState(stop)
	left := dashboardLeftStarting
	switch {
	case unit.runs() && !own(unit):
		left = dashboardLeftToOther
	case unit.runs():
		if _, err := askUserManager(stop, "stop", "--no-block", unitDashboard); err == nil {
			return
		}
	}
	// A unit that does not run after Ctrl-C may be one the manager has not made yet.
	if ctx.Err() != nil || !unit.known {
		fmt.Fprintln(out, colTop+left)
	}
}

// sayWhenLong writes words to out once dashboardSayAfter has passed, unless done is called first. What the caller writes
// meanwhile goes through the writer it returns.
func sayWhenLong(out io.Writer, words string) (shared io.Writer, done func()) {
	w := &sharedWriter{w: out}
	over, ended := make(chan struct{}), make(chan struct{})
	long := dashboardAfter(dashboardSayAfter)
	go func() {
		defer close(ended)
		select {
		case <-over:
		case <-long:
			fmt.Fprintln(w, colTop+words)
		}
	}()
	return w, func() { close(over); <-ended }
}

// sharedWriter is a writer two goroutines may use.
type sharedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *sharedWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
