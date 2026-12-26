// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/sys/unix"
)

// listener adds a bind or listen line of a watched run.
func (r *run) listener(op, proto, dst string) *record.Event {
	return r.add(record.KindNet, record.VerdictObserved, record.NetPayload{Op: op, Proto: proto, Dst: dst})
}

// serve adds the lines of a TCP server on dst.
func (r *run) serve(dst string) {
	r.listener("bind", "tcp", dst)
	r.listener("listen", "tcp", dst)
}

// watched is newRun as this build records a watch: at this record revision.
func watched(t *testing.T) *run {
	r := newRun(t, "/work")
	setStart(t, r, func(p *record.RunStartPayload) { p.RecordMinor = record.Minor })
	return r
}

func setStart(t *testing.T, r *run, f func(*record.RunStartPayload)) {
	t.Helper()
	var p record.RunStartPayload
	if err := r.events[0].DecodePayload(&p); err != nil {
		t.Fatal(err)
	}
	f(&p)
	if err := r.events[0].SetPayload(p); err != nil {
		t.Fatal(err)
	}
}

// listenOf is net.listen as the loader reads it from the proposal, nil when the file has none.
func listenOf(t *testing.T, p *Proposal) []string {
	t.Helper()
	c := load(t, p.Contract())
	return c.Net.Listen
}

const portsUnknown = "#   - ports: this record does not show"

// TestAListenerIsProposed: what a run's programs listened on is in net.listen as they asked for it, never in net.allow,
// and a list is written only where the run needs one.
func TestAListenerIsProposed(t *testing.T) {
	for _, tc := range []struct {
		name string
		does func(*run)
		want []string // net.listen
		says []string
		not  []string
	}{
		{"a server on this machine", func(r *run) { r.serve("127.0.0.1:8081") }, []string{"tcp://127.0.0.1:8081"},
			[]string{`- "tcp://127.0.0.1:8081"  # seen once`, "nothing else can listen, UDP and Unix sockets included"}, []string{"every address", "does not show a program listening"}},
		{"a server on every address", func(r *run) { r.serve("0.0.0.0:3000"); r.serve("[::]:3000") }, []string{"tcp://0.0.0.0:3000", "tcp://[::]:3000"},
			[]string{"on every address of this machine, so other machines"}, nil},
		{"any free port: the port asked for, not the one it got", func(r *run) {
			r.listener("bind", "tcp", "127.0.0.1:0")
			r.listener("listen", "tcp", "127.0.0.1:40001")
			r.listener("bind", "tcp", "127.0.0.1:0")
			r.listener("listen", "tcp", "127.0.0.1:40002")
		}, []string{"tcp://127.0.0.1:0"}, []string{"seen 2 times; any free port"}, []string{"4000", "does not show a program listening"}},
		{"a listen with no bind", func(r *run) { r.listener("listen", "tcp", "0.0.0.0:0") }, []string{"tcp://0.0.0.0:0"}, []string{"any free port"}, nil},
		{"a socket the run was handed", func(r *run) { r.listener("listen", "tcp", "127.0.0.1:80") }, []string{"tcp://127.0.0.1:80"}, nil, nil},
		{"a port that was in use", func(r *run) { r.listener("bind", "tcp", "127.0.0.1:3000"); r.serve("127.0.0.1:3001") },
			[]string{"tcp://127.0.0.1:3000", "tcp://127.0.0.1:3001"}, []string{"does not show a program listening there: the port was in use"}, nil},
		{"a port that was in use at the listen", func(r *run) {
			for _, port := range []string{"3000", "0"} {
				r.listener("bind", "tcp", "127.0.0.1:"+port)
				r.add(record.KindNet, record.VerdictObserved, record.NetPayload{Op: "listen", Proto: "tcp", Dst: "127.0.0.1:3000",
					SyscallRet: -int64(unix.EADDRINUSE), SyscallErrno: int(unix.EADDRINUSE)})
			}
		}, []string{"tcp://127.0.0.1:0", "tcp://127.0.0.1:3000"}, []string{`3000"  # seen once; the record does not show a program listening there: the port was in use`}, nil},
		{"with everything else the run listened on", func(r *run) {
			r.listener("bind", "unix", "unix:/work/run/s.sock")
			r.listener("bind", "unix", "unix:@svc")
			r.listener("bind", "udp", "127.0.0.1:5353")
			r.serve("127.0.0.1:8081")
		}, []string{"tcp://127.0.0.1:8081", "udp://127.0.0.1:5353", "unix:@svc", "unix:/work/run/s.sock"}, nil, nil},
		{"UDP and Unix sockets alone need no list", func(r *run) {
			r.listener("bind", "unix", "unix:/work/run/s.sock")
			r.listener("bind", "udp", "0.0.0.0:0")
		}, nil, nil, []string{"listen:", "ports:"}},
		{"a mapped address and an interface's", func(r *run) { r.serve("[::ffff:127.0.0.1]:8081"); r.serve("[fe80::1%eth0]:8082") },
			[]string{"tcp://127.0.0.1:8081", "tcp://[fe80::1]:8082"}, nil, nil},
		{"its own server on a picked port", func(r *run) {
			r.listener("bind", "tcp", "127.0.0.1:0")
			r.listener("listen", "tcp", "127.0.0.1:40001")
			r.net("tcp", "127.0.0.1:40001")
			r.listener("bind", "tcp", "0.0.0.0:0")
			r.listener("listen", "tcp", "0.0.0.0:40002")
			r.net("tcp", "127.0.0.1:40002")
		}, []string{"tcp://0.0.0.0:0", "tcp://127.0.0.1:0"},
			[]string{"observed, not allowed: the run's own server on ports 40001 and 40002 (seen 2 times): the system picked the port", "write own_servers: true under net:"}, nil},
		{"a socket whose name fits no entry", func(r *run) {
			r.listener("bind", "unix", "unix:/work/"+strings.Repeat("d", 110)+"/s.sock")
			r.serve("127.0.0.1:8081")
		}, []string{"tcp://127.0.0.1:8081"}, []string{"tego would not accept it, and beside a net.listen list the run cannot make it"}, nil},
		{"no listener", func(r *run) { r.net("tcp", "160.79.104.10:443") }, nil, nil, []string{"listen:", "ports:"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := watched(t)
			tc.does(r)
			r.end(1<<20, 5, 0)
			p := r.propose(Options{})
			text := p.Contract()
			c := load(t, text)
			text = strings.ReplaceAll(text, "\n      # ", " ") // a long note goes on on the next line
			if !slices.Equal(c.Net.Listen, tc.want) {
				t.Errorf("net.listen = %q, want %q\n%s", c.Net.Listen, tc.want, text)
			}
			for _, e := range c.Net.Allow {
				if !strings.Contains(e, "160.79") {
					t.Errorf("%q is proposed as a place to connect to", e)
				}
			}
			for _, w := range tc.says {
				if !strings.Contains(text, w) {
					t.Errorf("the proposal lacks %q\n%s", w, text)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(text, w) {
					t.Errorf("the proposal says %q\n%s", w, text)
				}
			}
		})
	}
}

// TestASocketFileNeedsItsFolder: the folder a Unix socket's file is made in is a write entry, as for any other file.
func TestASocketFileNeedsItsFolder(t *testing.T) {
	r := watched(t)
	r.listener("bind", "unix", "unix:/work/run/s.sock")
	c := r.propose(Options{}).Contract()
	if got := entries(c, "fs"); !slices.Contains(got, "/work/run/") {
		t.Errorf("fs.write = %q, want the socket's folder /work/run/", got)
	}
}

// TestARefusedOrFailedBindIsNotProposed: only a port in use is one the next run may get.
func TestARefusedOrFailedBindIsNotProposed(t *testing.T) {
	r := watched(t)
	bind := func(v record.Verdict, dst string, errno unix.Errno) {
		r.add(record.KindNet, v, record.NetPayload{Op: "bind", Proto: "tcp", Dst: dst, SyscallRet: -int64(errno), SyscallErrno: int(errno)})
	}
	bind(record.VerdictRefused, "127.0.0.1:1111", unix.EACCES)
	bind(record.VerdictAllow, "127.0.0.1:2222", unix.EADDRNOTAVAIL)
	bind(record.VerdictAllow, "127.0.0.1:3333", unix.EADDRINUSE)
	bind(record.VerdictAllow, "127.0.0.1:4444", 0)
	p := r.propose(Options{})
	if got, want := listenOf(t, p), []string{"tcp://127.0.0.1:3333", "tcp://127.0.0.1:4444"}; !slices.Equal(got, want) {
		t.Errorf("net.listen = %q, want %q", got, want)
	}
	if p.Refused != 1 || p.Failed != 1 {
		t.Errorf("refused %d failed %d, want 1 and 1", p.Refused, p.Failed)
	}
}

// TestManyPortsAreNotListed: a program that picks its own port each time is said, not written down port by port, and with
// no other TCP port the list stays out, since an empty one would refuse the run's UDP and Unix sockets too.
func TestManyPortsAreNotListed(t *testing.T) {
	for _, extra := range []bool{false, true} {
		r := watched(t)
		for i := range maxPorts + 1 {
			r.serve(fmt.Sprintf("127.0.0.1:%d", 40000+i))
			r.listener("bind", "unix", fmt.Sprintf("unix:/work/tmp/%d.sock", i))
		}
		var want []string
		if extra {
			r.serve("127.0.0.1:8081")
			r.serve("0.0.0.0:80")
			want = []string{"tcp://0.0.0.0:80"}
		}
		p := r.propose(Options{})
		text := p.Contract()
		if got := listenOf(t, p); !slices.Equal(got, want) {
			t.Errorf("net.listen = %q, want %q", got, want)
		}
		if !strings.Contains(text, "observed, not allowed: tcp 127.0.0.1, ") || !strings.Contains(text, "different ports from ") {
			t.Errorf("the ports left out are not said:\n%s", text)
		}
		if got := strings.Contains(text, "17 different Unix sockets in /work/tmp"); got != extra {
			t.Errorf("the sockets left out are said: %v, want %v (they matter only beside a list)\n%s", got, extra, text)
		}
	}
}

// TestARecordThatShowsNoListenersSaysSo: an older watch, and a run whose rules left the network open, have no line for a
// program that listened; learn says that it cannot know, and says nothing where it does.
func TestARecordThatShowsNoListenersSaysSo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start func(*record.RunStartPayload)
		net   record.Verdict // the verdict of one connect no rule covered
		says  bool
	}{
		{"an older watch", func(p *record.RunStartPayload) { p.RecordMinor = record.MinorAttemptMarks }, record.VerdictObserved, true},
		{"this build's watch", func(p *record.RunStartPayload) { p.RecordMinor = record.Minor }, record.VerdictObserved, false},
		{"an enforced run with an open network", func(p *record.RunStartPayload) { p.Tier, p.RecordMinor = "landlock", record.Minor }, record.VerdictAllow, true},
		{"an enforced run", func(p *record.RunStartPayload) { p.Tier, p.RecordMinor = "landlock", record.Minor }, record.VerdictRefused, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRun(t, "/work")
			setStart(t, r, tc.start)
			e := r.add(record.KindNet, tc.net, record.NetPayload{Proto: "tcp", Dst: "160.79.104.10:443"})
			e.Rule = agent.UnmatchedRule
			if got := strings.Contains(r.propose(Options{}).Contract(), portsUnknown); got != tc.says {
				t.Errorf("says that the record shows no ports: %v, want %v", got, tc.says)
			}
			r.serve("127.0.0.1:8081")
			if c := r.propose(Options{}).Contract(); strings.Contains(c, portsUnknown) {
				t.Errorf("says so of a record that has a listener:\n%s", c)
			}
		})
	}
}
