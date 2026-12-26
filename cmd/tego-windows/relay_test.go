// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/relaymux"
)

var (
	okCode      = strings.Repeat("a", 32)
	okChallenge = strings.Repeat("b", 64)
	okProof     = strings.Repeat("c", 64)
	okLine      = "TEGO_DASHBOARD_OPEN port=8484 code=" + okCode + " challenge=" + okChallenge + " proof=" + okProof + "\n"
)

func TestParseOpenLine(t *testing.T) {
	o, err := parseOpenLine(okLine)
	if err != nil || o.port != 8484 || o.code != okCode || o.challenge != okChallenge || o.proof != okProof {
		t.Fatalf("%+v %v", o, err)
	}
}

// TestParseOpenLineRefuses: the relay opens nothing on a line it does not fully understand, a WSL warning before
// or after the line included.
func TestParseOpenLineRefuses(t *testing.T) {
	for name, s := range map[string]string{
		"empty":             "",
		"no newline":        strings.TrimSuffix(okLine, "\n"),
		"warning first":     "wsl: Failed to start the systemd user session\n" + okLine,
		"warning after":     okLine + "more\n",
		"carriage return":   strings.Replace(okLine, "\n", "\r\n", 1),
		"port zero":         strings.Replace(okLine, "port=8484", "port=0", 1),
		"port too big":      strings.Replace(okLine, "port=8484", "port=65536", 1),
		"port padded":       strings.Replace(okLine, "port=8484", "port=08484", 1),
		"short code":        strings.Replace(okLine, okCode, "abc", 1),
		"upper-case code":   strings.Replace(okLine, okCode, strings.ToUpper(okCode), 1),
		"swapped fields":    strings.Replace(okLine, "port=8484 code="+okCode, "code="+okCode+" port=8484", 1),
		"extra field":       strings.Replace(okLine, "\n", " token="+okCode+"\n", 1),
		"another line kind": strings.Replace(okLine, "TEGO_DASHBOARD_OPEN", "TEGO_DASHBOARD_LINK", 1),
	} {
		if _, err := parseOpenLine(s); err == nil {
			t.Errorf("%s: accepted %q", name, s)
		}
	}
}

func TestParseRelayState(t *testing.T) {
	s, err := parseRelayState([]byte(`{"pid":42,"start":133000000000000000,"port":8484,"exe":"C:\\Users\\p\\AppData\\Local\\Tego\\bin\\tego.exe"}`))
	if err != nil || s.PID != 42 || s.Port != 8484 {
		t.Fatalf("%+v %v", s, err)
	}
	for _, b := range []string{``, `{}`, `{"pid":42,"start":1,"port":0,"exe":"x"}`, `{"pid":42,"port":1,"exe":"x"}`, `not json`} {
		if _, err := parseRelayState([]byte(b)); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

// TestJudgeRelay is the reuse rule: a recorded relay is reused only when it is alive with its recorded creation
// time, runs this program as this user and is the only listener on [::1] at the dashboard's port; any other
// listener means the port is taken and nothing is shared.
func TestJudgeRelay(t *testing.T) {
	const exe = `C:\Users\p\AppData\Local\Tego\bin\tego.exe`
	const sid = "S-1-5-21-1-2-3-1001"
	rec := &relayState{PID: 42, Start: 99, Port: 8484, Exe: exe}
	alive := processFacts{open: true, start: 99, exe: exe, sid: sid}
	mine := []listenerFacts{{addr: "::1", pid: 42}}
	cases := []struct {
		name      string
		rec       *relayState
		proc      processFacts
		port      int
		listeners []listenerFacts
		want      relayVerdict
	}{
		{"nothing recorded, port free", nil, processFacts{}, 8484, nil, relayStart},
		{"nothing recorded, port held", nil, processFacts{}, 8484, []listenerFacts{{addr: "::1", pid: 7}}, relayTaken},
		{"ours", rec, alive, 8484, mine, relayCheck},
		{"ours, path case differs", rec, processFacts{open: true, start: 99, exe: strings.ToUpper(exe), sid: sid}, 8484, mine, relayCheck},
		{"ours, for another port", rec, alive, 9000, nil, relayReplace},
		{"pid reused by another program", rec, processFacts{open: true, start: 100, exe: exe, sid: sid}, 8484, mine, relayTaken},
		{"pid reused, port free", rec, processFacts{open: true, start: 100, exe: `C:\x.exe`, sid: sid}, 8484, nil, relayStart},
		{"another user's tego.exe", rec, processFacts{open: true, start: 99, exe: exe, sid: "S-1-5-21-1-2-3-1002"}, 8484, mine, relayTaken},
		{"recorded pid gone, port free", rec, processFacts{}, 8484, nil, relayStart},
		{"ours, plus a wildcard listener", rec, alive, 8484, append([]listenerFacts{{addr: "::", pid: 6288}}, mine...), relayTaken},
		{"ours, but WSL holds [::1]", rec, alive, 8484, []listenerFacts{{addr: "::1", pid: 6288}}, relayTaken},
		{"listeners unknown", rec, alive, 8484, []listenerFacts{{addr: "unknown"}}, relayTaken},
		{"own user unknown", rec, processFacts{open: true, start: 99, exe: exe, sid: ""}, 8484, mine, relayTaken},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := sid
			if c.name == "own user unknown" {
				s = ""
			}
			if got := judgeRelay(c.rec, c.proc, c.port, c.listeners, exe, s); got != c.want {
				t.Fatalf("got %d, want %d", got, c.want)
			}
		})
	}
}

// TestRelayWords: every failure is one line naming what is missing and the one command to run (R7).
func TestRelayWords(t *testing.T) {
	for _, w := range []string{
		portTakenWords(8484, "nginx.exe (pid 7)"),
		portTakenWords(8484, ""),
		relayFailedWords("Tego's Linux did not answer:\n  EOF"),
		notYourDashboardWords(8484),
		portReservedWords(8484),
	} {
		if strings.Contains(w, "\n") || !strings.Contains(w, "run: tego ") || !strings.HasPrefix(w, "tego: ") {
			t.Errorf("%q", w)
		}
	}
	if w := portReservedWords(8484); !strings.Contains(w, "mirrored networking") || !strings.Contains(w, `%USERPROFILE%\.wslconfig`) {
		t.Errorf("%q", w)
	}
	if !strings.Contains(portTakenWords(8484, ""), "another program") {
		t.Error("an unnamed owner is not called another program")
	}
}

func TestOpensDashboard(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"dashboard"}, true},
		{[]string{"serve", "--open"}, true},
		{[]string{"dashboard", "--stop"}, false},
		{[]string{"serve"}, false},
		{[]string{"session", "list"}, false},
		{nil, false},
	} {
		if got := opensDashboard(c.args); got != c.want {
			t.Errorf("%v: %v", c.args, got)
		}
	}
}

// relayRig is a relay listener on 127.0.0.1 with its session to an in-process Linux end that echoes every stream
// it accepts and counts them.
func relayRig(t *testing.T, owner func(net.Conn) (uint32, error)) (addr string, streams *atomic.Int32, logs func() string) {
	t.Helper()
	ar, aw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	br, bw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	streams = &atomic.Int32{}
	go func() {
		lin, err := relaymux.Start(br, aw, relaymux.Options{Port: 8484})
		if err != nil {
			return
		}
		for {
			st, err := lin.Accept()
			if err != nil {
				return
			}
			streams.Add(1)
			go func() { _, _ = io.Copy(st, st); _ = st.CloseWrite() }()
		}
	}()
	win, err := relaymux.Start(ar, bw, relaymux.Options{Opener: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := helloPort(win.PeerPort(), 8484); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = win.Close() })
	var b strings.Builder
	var mu sync.Mutex
	go serveRelay(ln, win, owner, func(f string, a ...any) { mu.Lock(); fmt.Fprintf(&b, f+"\n", a...); mu.Unlock() })
	return ln.Addr().String(), streams, func() string { mu.Lock(); defer mu.Unlock(); return b.String() }
}

// TestRelayRefusesBeforeForwarding: a connection whose owner is refused is closed with nothing read from it and
// nothing forwarded, and no stream reaches Linux; an admitted one is carried both ways.
func TestRelayRefusesBeforeForwarding(t *testing.T) {
	refuse := func(net.Conn) (uint32, error) { return 77, errors.New("pid 77 runs as S-1-5-21-1-2-3-1002") }
	addr, streams, logs := relayRig(t, refuse)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: [::1]:8484\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 64))
	_ = c.Close()
	if n != 0 || err == nil {
		t.Fatalf("a refused connection got %d bytes back (%v)", n, err)
	}
	time.Sleep(100 * time.Millisecond)
	if streams.Load() != 0 {
		t.Fatalf("a refused connection reached Linux as %d streams", streams.Load())
	}

	admit := func(net.Conn) (uint32, error) { return 42, nil }
	addr, streams, logs2 := relayRig(t, admit)
	c, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("ping"))
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || string(got) != "ping" || streams.Load() != 1 {
		t.Fatalf("admitted connection: %q %v, %d streams", got, err, streams.Load())
	}
	if !strings.Contains(logs(), "refused") || !strings.Contains(logs2(), "admitted") {
		t.Fatalf("logs %q / %q", logs(), logs2())
	}
}

// TestJudgeStop: the record goes only when the relay is gone. A relay this window cannot look into or end, as one an
// administrator window started, is neither gone nor ended.
func TestJudgeStop(t *testing.T) {
	const exe = `C:\Users\p\AppData\Local\Tego\bin\tego.exe`
	const sid = "S-1-5-21-1-2-3-1001"
	rec := relayState{PID: 42, Start: 99, Port: 8484, Exe: exe}
	for _, c := range []struct {
		name  string
		facts processFacts
		self  string
		want  relayEnd
	}{
		{"ours", processFacts{open: true, start: 99, exe: exe, sid: sid}, sid, relayEnded},
		{"no such process", processFacts{gone: true}, sid, relayGone},
		{"the number is another process's", processFacts{open: true, start: 100, exe: exe, sid: sid}, sid, relayGone},
		{"another process that cannot be looked into", processFacts{start: 100}, sid, relayGone},
		{"same start, another program", processFacts{open: true, start: 99, exe: `C:\x.exe`, sid: sid}, sid, relayGone},
		{"its user cannot be read", processFacts{start: 99}, sid, relayRefused},
		{"nothing can be read", processFacts{}, sid, relayRefused},
		{"own user unknown", processFacts{open: true, start: 99, exe: exe}, "", relayRefused},
	} {
		if got := judgeStop(rec, c.facts, exe, c.self); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// TestPortConsent: the dashboard's own ports are opened as they are; any other only after a yes typed in a window.
func TestPortConsent(t *testing.T) {
	for _, port := range []int{dashboardPort, 8490, dashboardPortLast} {
		var out strings.Builder
		never := func() bool { t.Errorf("port %d: asked about", port); return false }
		if code := portConsent(port, never, strings.NewReader(""), &out, nil); code != 0 || out.Len() != 0 {
			t.Errorf("port %d: %d %q", port, code, out.String())
		}
	}
	for _, c := range []struct {
		port     int
		terminal bool
		typed    string
		want     int
	}{
		{8483, true, "y\n", 0}, {8500, true, "yes\r\n", 0}, {3000, true, "Y\n", 0},
		{3000, true, "\n", 1}, {3000, true, "n\n", 1}, {3000, true, "ja\n", 1}, {3000, true, "", 1},
		{8500, false, "y\n", 1}, {80, false, "", 1},
	} {
		var out strings.Builder
		code := portConsent(c.port, func() bool { return c.terminal }, strings.NewReader(c.typed), &out, nil)
		if code != c.want {
			t.Errorf("port %d, terminal %v, typed %q: %d, want %d", c.port, c.terminal, c.typed, code, c.want)
		}
		sentence := fmt.Sprintf("Linux wants the dashboard on port %d of this PC.", c.port)
		if !strings.Contains(out.String(), sentence) {
			t.Errorf("port %d: does not say %q: %q", c.port, sentence, out.String())
		}
		if c.terminal && !strings.Contains(out.String(), sentence+" Open it? [y/N]") {
			t.Errorf("port %d: no question: %q", c.port, out.String())
		}
		if !c.terminal && !strings.Contains(out.String(), "run tego dashboard in a window") {
			t.Errorf("port %d: no way on: %q", c.port, out.String())
		}
	}
	interrupts := make(chan os.Signal, 1)
	interrupts <- os.Interrupt
	unanswered, never := io.Pipe()
	defer func() { _ = never.Close() }()
	if code := portConsent(3000, func() bool { return true }, unanswered, io.Discard, interrupts); code != 130 {
		t.Errorf("Ctrl-C at the question: %d", code)
	}
}

// TestRelayLogStaysUnderItsLimit: a relay stays open for days, and what Linux writes to its standard error goes into
// the log: the log is emptied while the relay runs.
func TestRelayLogStaysUnderItsLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.log")
	if err := os.WriteFile(path, make([]byte, relayLogLimit+1), 0o600); err != nil {
		t.Fatal(err)
	}
	log := newRelayLog(path)
	defer func() { _ = log.f.Close() }()
	said := []byte(strings.Repeat("x", 4096))
	for i := range 4000 {
		log.printf("admitted %d", i)
		if _, err := log.Write(said); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Size() > relayLogLimit {
			t.Fatalf("after %d lines the log holds %d bytes (%v)", i, fi.Size(), err)
		}
	}
	log.printf("the last line")
	b, err := os.ReadFile(path)
	if err != nil || !strings.HasSuffix(string(b), "the last line\n") || strings.ContainsRune(string(b), 0) {
		t.Fatalf("the log's end: %q (%v)", b[max(0, len(b)-80):], err)
	}
}

// TestUninstallLeavesTheRelay: tego uninstall asks before it changes anything, and the installer ends the relay after
// the yes. The command's own entry never does.
func TestUninstallLeavesTheRelay(t *testing.T) {
	b, err := os.ReadFile("main_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "stopRelayProcess") {
		t.Error("main_windows.go ends the relay itself")
	}
}

// TestHelloPort: a Linux end that serves another port than the relay was started for is refused.
func TestHelloPort(t *testing.T) {
	if err := helloPort(8484, 8484); err != nil {
		t.Fatal(err)
	}
	if err := helloPort(9000, 8484); err == nil || !strings.Contains(err.Error(), "serves port 9000, not 8484") {
		t.Fatalf("%v", err)
	}
}
