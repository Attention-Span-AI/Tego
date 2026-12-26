// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/rootpath"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// How a person at the terminal learns that an ask waits (ADR 0122, G5). tego shares the terminal with the agent,
// often a full-screen TUI that owns every byte of it, so tego writes nothing into the terminal once the agent runs:
// a byte between two of the agent's writes can land inside one of its escape sequences and corrupt the screen, and
// tego cannot know when that is safe. It says what it has to say before the agent's first screen (askAnswerLine),
// and later only outside the terminal (the desktop notice below).

// askAnswerLine is the one line `tego run` (cmd, or tego watch --boundary) prints, once the run exists and before its
// agent starts, when the contract can ask: the run id `tego ask` takes and the exact commands that answer. desktop
// says whether a desktop notice will also say when an ask waits.
func askAnswerLine(cmd string, run identity.RunID, desktop, viaSudo bool) string {
	id := string(run)
	list, why := typedFor(viaSudo, "ask "+id)
	approve, _ := typedFor(viaSudo, "approve "+id+" <ask_id>")
	line := fmt.Sprintf("%s: %s can hold an operation for your approval; answer from another terminal: %s, "+
		"then %s (or deny), or on the dashboard's Approvals page", cmd, id, list, approve)
	if why != "" {
		line += " (" + strings.TrimSuffix(why, ".") + ")"
	}
	if desktop {
		line += "; a desktop notice says when one waits"
	}
	return record.Printable(line) + "\n"
}

// typedFor is a tego command as the person types it in another terminal for this run: with sudo when the run is root's,
// which their own tego does not find. why is "" unless a root command cannot name this tego (sudoSelf).
func typedFor(viaSudo bool, args string) (command, why string) {
	if !viaSudo {
		return "tego " + args, ""
	}
	if command, why = sudoSelf(args); why != "" {
		command = "tego " + args + " as root"
	}
	return command, why
}

// keptAnswersLine is the one line a run prints when it started with standing answers its agent's earlier runs left (ask.remember):
// how many, from which run, for how long answers stand, and the two commands that list and take them back.
func keptAnswersLine(cmd string, s tegoruntime.StartedRun, viaSudo bool) string {
	id := string(s.ID)
	list, _ := typedFor(viaSudo, "ask standing "+id)
	forget, _ := typedFor(viaSudo, "ask forget "+id+" <ask_id>")
	return record.Printable(fmt.Sprintf("%s: %s starts with %d standing %s kept from earlier runs of this agent (ask.remember %s; the newest from %s): "+
		"%s lists them, %s (or --all) takes them back", cmd, id, s.Kept, pluralWord(s.Kept, "answer", "answers"), askproto.SpanWords(s.KeptFor), s.KeptFrom, list, forget)) + "\n"
}

// askNotices says which notices a run gives: the answer line when the contract can ask and ask.notify holds cli, and
// the desktop notice when it holds desktop, the run is at tier landlock and its launcher is not root. Tier landlock's
// launcher places no fanotify mark (only enforce/cgroup arms, ADR 0021 (3)), so it may start a process during the
// run; and a root launcher does not start a program into the person's desktop session.
func askNotices(rt *agent.RuleTable, notify []string, tier backend.Tier, euid int) (line, desktop bool) {
	if rt == nil || rt.AskConfig == nil {
		return false, false
	}
	return slices.Contains(notify, "cli"), slices.Contains(notify, "desktop") && tier == backend.TierLandlock && euid != 0
}

// askNoticesFor is the run's two notices as runtime.Deps hooks (askNotices says which): started prints the answer
// line once the run exists, before its agent starts; askPending is the desktop notice's tell. stop ends the desktop
// notice once the run is over. A run whose desktop notice finds no notifier says why in tego's own log only, never on
// the terminal (the quiet start). The answer line names cmd, the command starting the run.
func askNoticesFor(rt *agent.RuleTable, m *config.Machine, tier backend.Tier, cmd string, stderr io.Writer) (started func(tegoruntime.StartedRun) error,
	askPending func(tegoruntime.AskPending), stop func()) {
	stop = func() {}
	line, desktop := askNotices(rt, m.Ask.Notify.Value, tier, os.Geteuid())
	if desktop {
		bin, err := notifierPath(os.Getenv("PATH"))
		if err != nil {
			ownLogger(m).Info("run: no desktop notice for this run's asks", "why", err.Error())
			desktop = false
		} else {
			name := ""
			if rt.Contract != nil {
				name = rt.Contract.Name
			}
			n := newDesktopNotice(bin, notifierEnv(os.Environ()), name, func(err error) {
				ownLogger(m).Info("run: a desktop notice was not given", "why", err.Error())
			})
			askPending, stop = n.tell, n.stop
		}
	}
	if line || (rt != nil && rt.AskConfig != nil && rt.AskConfig.Remember > 0) {
		_, viaSudo := config.InvokingUID()
		started = func(s tegoruntime.StartedRun) error {
			// A line that cannot be written does not end the run.
			if line {
				_, _ = io.WriteString(stderr, askAnswerLine(cmd, s.ID, desktop, viaSudo))
			}
			if s.Kept > 0 {
				_, _ = io.WriteString(stderr, keptAnswersLine(cmd, s, viaSudo))
			}
			return nil
		}
	}
	return started, askPending, stop
}

// notifierPath finds the desktop notifier for a run whose environment's PATH is path: notify-send, trusted. A test
// build replaces it (asknotice_testhook.go), so no test reaches the person's own desktop.
var notifierPath = findNotifier

// errNoNotifier is a PATH with no trusted notify-send.
var errNoNotifier = errors.New("no notify-send owned by root and writable by root alone on PATH")

// findNotifier is the first notify-send on path (absolute entries only) that rootpath.Walk accepts: every folder and
// link from / to the file is root's alone (the store as the walk admits it), so a link in a folder the person, and so
// the agent, can write is no notifier wherever it points. It returns the file the walk ended at, and that file is the
// one started later, never the name looked up.
func findNotifier(path string) (string, error) { return findNotifierIn(path, rootpath.Real) }

// findNotifierIn is findNotifier over fsys, which a test lays out.
func findNotifierIn(path string, fsys rootpath.FS) (string, error) {
	var why []string
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		bin, err := rootpath.Walk(fsys, filepath.Join(dir, "notify-send"))
		if errors.Is(err, rootpath.ErrNoFile) {
			continue
		}
		if err == nil {
			return bin, nil
		}
		why = append(why, err.Error())
	}
	if len(why) > 0 {
		return "", fmt.Errorf("%w (%s)", errNoNotifier, strings.Join(why, "; "))
	}
	return "", errNoNotifier
}

// notifierEnv is the part of tego's own environment a desktop notifier needs to reach the session bus and show text:
// nothing else of the person's environment (a secret in it included) is handed to it.
func notifierEnv(environ []string) []string {
	keep := []string{"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "HOME", "LANG", "LC_ALL", "LC_MESSAGES"}
	var env []string
	for _, kv := range environ {
		if k, _, ok := strings.Cut(kv, "="); ok && slices.Contains(keep, k) {
			env = append(env, kv)
		}
	}
	return env
}

// notifierTimeout bounds one notifier: one still running after it is killed. A variable so a test can leave the
// notifier's end to its caller's.
var notifierTimeout = 5 * time.Second

// notifyOperation is the helper operation that runs one notifier. The notifier is not a child of the launcher: a check
// helper of this program starts it, and a helper ends with its caller (ADR 0144, "A worker ends with its caller"), so a
// notifier that hangs does not outlive a launcher that was killed.
const notifyOperation = "cli.desktop-notice"

// noticeStart is what the launcher hands the helper: the notifier it found and checked, what to run it with, and how
// long it may take.
type noticeStart struct {
	Bin       string
	Argv, Env []string
	Within    time.Duration
}

func init() { contracts.RegisterHelperOperation(notifyOperation, runNotifier) }

// desktopNotice sends a desktop notice for each held request of one run, from tego's own process, outside the run.
// tell never waits: at most one notifier runs and one request waits behind it, and a request told while one waits is
// dropped (a burst of asks gives two notices, and `tego ask` lists them all).
type desktopNotice struct {
	bin, agent string
	env        []string
	queue      chan tegoruntime.AskPending
	cancel     context.CancelFunc
	done       sync.WaitGroup
	// lost is told why a notice was not given because no helper ran it; nil tells nobody.
	lost func(error)
}

// newDesktopNotice starts the notice's worker for notifier bin (an absolute path), run with env, naming agent.
func newDesktopNotice(bin string, env []string, agent string, lost func(error)) *desktopNotice {
	ctx, cancel := context.WithCancel(context.Background())
	n := &desktopNotice{bin: bin, agent: agent, env: env, queue: make(chan tegoruntime.AskPending, 1), cancel: cancel, lost: lost}
	n.done.Go(func() { n.work(ctx) })
	return n
}

// tell queues p, or drops it when one already waits. It is Deps.AskPending.
func (n *desktopNotice) tell(p tegoruntime.AskPending) {
	select {
	case n.queue <- p:
	default:
	}
}

// stop ends the goroutine that sends the notices and waits for it. A notifier still running is then ended by its
// helper, which sees that the caller has given up: stop does not wait for that.
func (n *desktopNotice) stop() {
	n.cancel()
	n.done.Wait()
}

// work runs one notifier per queued request until ctx ends.
func (n *desktopNotice) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-n.queue:
			n.send(ctx, p)
		}
	}
}

// send runs the notifier for p in a helper and waits for it, at most notifierTimeout or until ctx ends.
func (n *desktopNotice) send(ctx context.Context, p tegoruntime.AskPending) {
	summary := "Tego: approval waiting"
	body := fmt.Sprintf("%s waits for your answer (%s). Run: tego ask %s", markupText(n.agent), markupText(p.Op), markupText(string(p.Run)))
	payload, err := json.Marshal(noticeStart{Bin: n.bin, Argv: []string{"-a", "tego", "--", summary, body}, Env: n.env, Within: notifierTimeout})
	if err != nil {
		return // strings and a number: they marshal
	}
	reply, err := contracts.HelperExchange(ctx, notifyOperation, payload)
	if err != nil {
		// A notice that could not be given is not the run's failure. One lost while the run goes on is said.
		if ctx.Err() == nil && n.lost != nil {
			n.lost(err)
		}
		return
	}
	// The launcher is a child subreaper while its run goes, so the helper's worker is its child once the helper's own
	// launcher has ended: it is waited for, or it stays a zombie until the run ends. ECHILD in a process that is none.
	if pid, err := strconv.Atoi(string(reply)); err == nil && pid > 0 {
		var status syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &status, 0, nil)
	}
}

// runNotifier is the helper's half of send. It runs the notifier until it ends, has had its time, or the caller has
// gone, and answers the helper's own pid, for the caller to wait for. It answers that for a notifier that could not
// start too: the caller has no use for the reason, and the helper is its child either way.
func runNotifier(ctx context.Context, payload []byte) ([]byte, error) {
	var req noticeStart
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	// The helper stays while it has a child: ctx is cancelled when the caller goes, and the child is killed here.
	release, err := contracts.KeepWorker(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	// A notifier touches no location, so the location's clock does not run while it does.
	ctx, resume := contracts.PauseLocation(ctx, req.Within+time.Second)
	defer resume()
	// The helper is in the launcher's process group, so what the terminal sends that group (Ctrl-C, Ctrl-\, a terminal
	// that closes) reaches it, and not the notifier, which has a session of its own. The helper holds the notifier's
	// only timer and kill, so it takes those signals and goes on for as long as it has that child.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM)
	defer signal.Stop(signals)
	if cmd, err := startNotifier(req.Bin, req.Argv, req.Env); err == nil {
		awaitNotifier(ctx, cmd, req.Within)
	}
	return []byte(strconv.Itoa(os.Getpid())), nil
}

// awaitNotifier waits for the notifier cmd until it ends, has run for within, or ctx ends, and leaves it ended and
// waited for.
func awaitNotifier(ctx context.Context, cmd *proc.Cmd, within time.Duration) {
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	timer := time.NewTimer(within)
	defer timer.Stop()
	select {
	case <-exited:
	case <-timer.C:
	case <-ctx.Done():
	}
	_ = cmd.Process.Kill() // a notifier that hangs (no session bus answering) is not the run's to wait for
	<-exited
}

// markupText is s with control bytes made visible (record.Printable) and the notification markup's three special
// characters escaped, so a name shows as text and never as markup a notification server would act on.
func markupText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(record.Printable(s))
}

// startNotifier starts the notifier: argv only, no shell; no standard stream of tego's (the null device), so it can
// neither write into the agent's terminal nor read from it; and a session of its own, outside the terminal's
// foreground group, so a Ctrl-C meant for the agent does not reach it. It runs only for a tier-landlock run of a
// non-root launcher (askNotices), whose process places no fanotify mark.
func startNotifier(bin string, argv, env []string) (*proc.Cmd, error) {
	cmd := proc.Command(bin, argv...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if _, err := proc.Start(cmd); err != nil {
		return nil, err
	}
	return cmd, nil
}
