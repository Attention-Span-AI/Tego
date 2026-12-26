// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/winpeer"
	"golang.org/x/sys/windows"
)

// openDashboard opens the person's dashboard in their browser, after the Linux `tego dashboard` (or the guide) has
// started or reused it: it asks Tego's Linux for the port and a one-time open code, starts or reuses the relay,
// proves the relay reaches the person's dashboard, then opens http://[::1]:<port>/?o=<code>. On any failure it
// prints one line (R7) and opens nothing; Ctrl-C leaves any of its waits, with 130.
func openDashboard(interrupts <-chan os.Signal) int {
	info, err := dashboardOpenInfo(interrupts)
	if errors.Is(err, errLeft) {
		return leftOpening()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, relayFailedWords(err.Error()))
		return 125
	}
	got := time.Now()
	switch code := portConsent(info.port, consoleReady, os.Stdin, os.Stderr, interrupts); code {
	case 0:
	case 130:
		return leftOpening()
	default:
		return code
	}
	if code := ensureRelay(info, interrupts); code != 0 {
		return code
	}
	if time.Since(got) > openCodeFresh {
		// A cold relay start can outlast the code's minute: ask for a fresh one, for the same port.
		fresh, err := dashboardOpenInfo(interrupts)
		if errors.Is(err, errLeft) {
			return leftOpening()
		}
		if err != nil || fresh.port != info.port {
			fmt.Fprintln(os.Stderr, relayFailedWords("the dashboard changed while its connection started"))
			return 125
		}
		info = fresh
	}
	link := "http://[::1]:" + strconv.Itoa(info.port) + "/?o=" + info.code
	if err := openBrowser(link); err != nil {
		fmt.Fprintln(os.Stderr, "tego: your browser did not open ("+oneLine(err.Error())+"); run: tego dashboard")
		return 125
	}
	fmt.Println("Opened the dashboard in your browser.")
	return 0
}

// openCodeFresh is how old an open code may be when the browser is opened: the dashboard honours one for 60 s
// (web/opencode.go), and a browser takes some seconds to start.
const openCodeFresh = 40 * time.Second

// adminRelayWords is said when the relay may not be ended from this window.
const adminRelayWords = "The dashboard's connection was started from an administrator window. Run tego dashboard --stop there."

// leftOpening is the end of a wait the person left: what still runs, and 130.
func leftOpening() int {
	fmt.Fprintln(os.Stderr, dashboardLeftOpenWords)
	return 130
}

// dashboardOpenInfo runs `windows-entry --dashboard-open` (`tego dashboard-relay open` in the person's scope) and
// reads its one line from a private pipe.
func dashboardOpenInfo(interrupts <-chan os.Signal) (openInfo, error) {
	cmd := proc.Command(systemProgram("wsl.exe"), append(wslBaseArguments(), "--dashboard-open")...)
	var stdout, stderr startupLog
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := startWindowsCommand(cmd); err != nil {
		return openInfo{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ended, err := await(done, interrupts, os.Stderr, dashboardStillOpening)
	if err != nil {
		_ = cmd.Process.Kill()
		<-done //nolint:errcheck // the killed child's status says nothing more
		return openInfo{}, err
	}
	if ended != nil {
		if left(interrupts) {
			return openInfo{}, errLeft
		}
		cause := strings.TrimSpace(string(stderr.data))
		if cause == "" {
			cause = ended.Error()
		}
		return openInfo{}, errors.New(cause)
	}
	return parseOpenLine(string(stdout.data))
}

// ensureRelay leaves one relay of this user serving info.port and proven to reach the person's dashboard, or says
// why not and returns nonzero.
func ensureRelay(info openInfo, interrupts <-chan os.Signal) int {
	sid, err := winpeer.SelfUser()
	if err != nil {
		fmt.Fprintln(os.Stderr, relayFailedWords("this Windows user could not be read: "+err.Error()))
		return 125
	}
	exe := processImage(uint32(os.Getpid()))
	for attempt := 0; ; attempt++ {
		if attempt > 3 {
			fmt.Fprintln(os.Stderr, relayFailedWords("the previous relay could not be stopped"))
			return 125
		}
		rec := readRelayState()
		var facts processFacts
		if rec != nil {
			facts = readProcess(rec.PID)
		}
		listeners := listenersOn(info.port)
		switch judgeRelay(rec, facts, info.port, listeners, exe, sid) {
		case relayTaken:
			owner, _ := portOwner(info.port)
			fmt.Fprintln(os.Stderr, portTakenWords(info.port, owner))
			return 1
		case relayReplace:
			if stopRelayProcess(*rec) == relayRefused {
				fmt.Fprintln(os.Stderr, "tego: "+adminRelayWords)
				return 1
			}
			continue
		case relayCheck:
			// A relay left from before may hold a connection that is dead and never says so, for example after the
			// computer slept. Its silence is bounded, and what follows is a new relay, not a failure.
			limit := time.Duration(0)
			if attempt == 0 {
				limit = relaySilence
			}
			proven, err := challengeAnswered(info, limit, interrupts)
			if err != nil {
				return leftOpening()
			}
			if proven {
				return 0
			}
			if attempt > 0 {
				fmt.Fprintln(os.Stderr, notYourDashboardWords(info.port))
				return 1
			}
			// Ours but not reaching the dashboard: repair once.
			if stopRelayProcess(*rec) == relayRefused {
				fmt.Fprintln(os.Stderr, "tego: "+adminRelayWords)
				return 1
			}
			continue
		case relayStart:
			if attempt > 1 {
				fmt.Fprintln(os.Stderr, relayFailedWords("the relay did not stay up"))
				return 125
			}
			err := startRelay(info.port, interrupts)
			if errors.Is(err, errLeft) {
				return leftOpening()
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err.Error())
				return 125
			}
			proven, err := challengeAnswered(info, 0, interrupts)
			if err != nil {
				return leftOpening()
			}
			if !proven {
				fmt.Fprintln(os.Stderr, notYourDashboardWords(info.port))
				return 1
			}
			return 0
		}
	}
}

// listenersOn are the IPv6 listeners on port: [::1] and [::] are the ones that can answer [::1].
func listenersOn(port int) []listenerFacts {
	rows, err := winpeer.Listeners()
	if err != nil {
		// Unknown listeners: report one that is no relay's, so judgeRelay refuses rather than guesses.
		return []listenerFacts{{addr: "unknown"}}
	}
	var out []listenerFacts
	for _, r := range rows {
		if int(r.Local.Port()) == port {
			out = append(out, listenerFacts{addr: r.Local.Addr().WithZone("").String(), pid: r.PID})
		}
	}
	return out
}

// relaySilence is how long a relay found running may take to carry the challenge before it is replaced.
const relaySilence = 15 * time.Second

// challengeAnswered sends the helper's fresh challenge through [::1]:port, naming the dashboard's own Host, and
// reports whether the answer is the proof only the person's dashboard can give. The wait ends with the answer, with the
// connection (the relay closes it when it ends), with Ctrl-C, or after limit when that is not zero.
func challengeAnswered(info openInfo, limit time.Duration, interrupts <-chan os.Signal) (bool, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if limit > 0 {
		defer time.AfterFunc(limit, cancel).Stop()
	}
	answer := make(chan bool, 1)
	go func() { answer <- challengeProven(ctx, info) }()
	return await(answer, interrupts, os.Stderr, dashboardStillOpening)
}

func challengeProven(ctx context.Context, info openInfo) bool {
	port := strconv.Itoa(info.port)
	tr := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp6", net.JoinHostPort("::1", port))
	}}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are refused")
	}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/_tego/identity?challenge="+info.challenge, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 257))
	return err == nil && resp.StatusCode == http.StatusOK && string(b) == info.proof
}

// startRelay starts `tego.exe __relay <port>` with no console window, outside the caller's console, process group
// and (where Windows allows it) job, so it outlives this command and its terminal, and waits for its one status line.
// Until that line the relay watches the pipe this command holds (whileStarterWaits), so a window closed in the wait
// leaves none behind.
func startRelay(port int, interrupts <-chan os.Signal) error {
	self, err := os.Executable()
	if err != nil {
		return errors.New(relayFailedWords(err.Error()))
	}
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP)
	cmd, held, out, err := startHidden(self, port, flags|windows.CREATE_BREAKAWAY_FROM_JOB)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// The caller's job does not allow breakaway; the relay then ends with that job.
		cmd, held, out, err = startHidden(self, port, flags)
	}
	if err != nil {
		return errors.New(relayFailedWords(err.Error()))
	}
	defer func() { _ = held.Close(); _ = out.Close(); _ = cmd.Process.Release() }()
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReaderSize(out, 4096).ReadString('\n')
		line <- strings.TrimRight(s, "\r\n")
	}()
	s, err := await(line, interrupts, os.Stderr, dashboardStillOpening)
	if err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	if s == "READY" {
		return nil
	}
	if words, ok := strings.CutPrefix(s, "FAIL "); ok {
		return errors.New(words)
	}
	return errors.New(relayFailedWords("the relay ended before it was ready"))
}

// startHidden starts the relay; held is the pipe the relay watches while it starts.
func startHidden(self string, port int, flags uint32) (cmd *proc.Cmd, held io.WriteCloser, out io.ReadCloser, err error) {
	cmd = proc.Command(self, relayVerb, strconv.Itoa(port))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
	if held, err = cmd.StdinPipe(); err != nil {
		return nil, nil, nil, err
	}
	if out, err = cmd.StdoutPipe(); err != nil {
		_ = held.Close()
		return nil, nil, nil, err
	}
	if err := startWindowsCommand(cmd); err != nil {
		_ = held.Close()
		_ = out.Close()
		return nil, nil, nil, err
	}
	return cmd, held, out, nil
}

// openBrowser hands the link to Windows' handler for http links, the person's default browser.
func openBrowser(link string) error {
	cmd := proc.Command(systemProgram("rundll32.exe"), "url.dll,FileProtocolHandler", link)
	if err := startWindowsCommand(cmd); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		return nil // the handler is still busy starting the browser; it has the link
	}
}

func readRelayState() *relayState {
	p, err := relayStatePath()
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	s, err := parseRelayState(b)
	if err != nil {
		return nil
	}
	return &s
}

// stopRelayProcess ends the recorded relay, only when the pid still is that relay (same creation time, this
// program, this user). The record is removed when the relay is ended or gone, and kept when it may still run: a
// relay started by an administrator cannot be ended from an ordinary window.
func stopRelayProcess(rec relayState) relayEnd {
	sid, _ := winpeer.SelfUser()
	if end := judgeStop(rec, readProcess(rec.PID), processImage(uint32(os.Getpid())), sid); end != relayEnded {
		if end == relayGone {
			removeStaleRelayState(rec)
		}
		return end
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, rec.PID)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		removeStaleRelayState(rec)
		return relayGone
	}
	if err != nil {
		return relayRefused
	}
	defer func() { _ = windows.CloseHandle(h) }()
	start, err := handleCreationTime(h)
	if err != nil {
		return relayRefused
	}
	if start != rec.Start {
		removeStaleRelayState(rec) // the pid was reused between the check and the open
		return relayGone
	}
	if err := windows.TerminateProcess(h, 0); err != nil && !processEnded(rec.PID) {
		return relayRefused
	}
	_, _ = windows.WaitForSingleObject(h, 10000)
	removeStaleRelayState(rec)
	return relayEnded
}

// consoleReady reports whether a person can be asked, which is when standard input is a console window. What was
// typed before the question is thrown away, so that it does not answer it.
func consoleReady() bool {
	h, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	var mode uint32
	if err != nil || windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	_ = windows.FlushConsoleInputBuffer(h)
	return true
}

func handleCreationTime(h windows.Handle) (uint64, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, err
	}
	return uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), nil
}

// removeStaleRelayState removes the record when it still is rec.
func removeStaleRelayState(rec relayState) {
	if cur := readRelayState(); cur != nil && *cur == rec {
		if p, err := relayStatePath(); err == nil {
			_ = os.Remove(p)
		}
	}
}

// wslOutput runs a system program (wsl.exe) with argv, in the person's session, and returns what it printed on standard
// output; the program is ended when limit passes. Standard error is dropped: WSL's own warnings are not an answer.
func wslOutput(argv []string, limit time.Duration) (string, error) {
	cmd := proc.Command(systemProgram("wsl.exe"), argv...)
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	var stdout startupLog
	cmd.Stdout = &stdout
	if err := startWindowsCommand(cmd); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return string(stdout.data), err
	case <-time.After(limit):
		_ = cmd.Process.Kill()
		<-done //nolint:errcheck // the killed child's status says nothing more
		return string(stdout.data), errors.New("wsl.exe did not answer in time")
	}
}

// linuxRunning reports whether Tego's distribution is running, without starting it. When wsl.exe cannot say, it is
// taken as running: the command that follows then starts it, which is harmless.
func linuxRunning() bool {
	out, err := wslOutput([]string{"--list", "--running", "--quiet"}, 20*time.Second)
	return err != nil && out == "" || listsDistribution([]byte(out), "tego")
}

// releaseLinux asks Tego's Linux to stop what the dashboard command started there, unless a run is going
// (`tego dashboard-relay release`, through the same fixed entry as every command, inside the user scope).
func releaseLinux() releaseResult {
	argv, err := wslArguments([]string{"dashboard-relay", "release"})
	if err != nil {
		return releaseResult{}
	}
	out, _ := wslOutput(argv, 60*time.Second)
	return parseReleaseLine(out)
}

// linuxMirrored reports whether WSL's networking is mirrored, asked of the running WSL (`wslinfo --networking-mode`
// in Tego's Linux), and of .wslconfig only when WSL gave no answer. Tego's Linux is already up here, so this does not
// depend on how long it took to start. The question has a limit because its answer only says a certain failure early:
// without one, the relay's bind says the same (portReservedWords).
func linuxMirrored() bool {
	out, _ := wslOutput([]string{"--distribution", "tego", "--user", "tego", "--exec", "/usr/bin/wslinfo", "--networking-mode"}, 20*time.Second)
	cfg := ""
	if dir := os.Getenv("USERPROFILE"); dir != "" && filepath.IsAbs(dir) {
		if b, err := os.ReadFile(filepath.Join(dir, ".wslconfig")); err == nil {
			cfg = string(b)
		}
	}
	return networkingMirrored(out, cfg)
}

// stopDashboard is `tego dashboard --stop`: it ends this user's relay and then, in Tego's Linux and only when no run is
// going, the dashboard the command started there, whose connection to the Linux session is what kept Tego's Linux from
// stopping (dashboardStopWords says what happened).
func stopDashboard() int {
	ended := false
	if rec := readRelayState(); rec != nil {
		switch stopRelayProcess(*rec) {
		case relayEnded:
			ended = true
		case relayRefused:
			// The connection is still open, so the dashboard it reaches is left as it is.
			fmt.Fprintln(os.Stderr, adminRelayWords)
			return 1
		}
	}
	up := linuxRunning()
	var rel releaseResult
	if up {
		rel = releaseLinux()
	}
	fmt.Println(dashboardStopWords(ended, up, rel))
	return 0
}
