// SPDX-License-Identifier: AGPL-3.0-only

package runact

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runlock"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

// TestLostAnswerToARequest: an answer whose reply did not come, from the helper that hands over a stand-in file or from
// the run's broker, is ErrNoAnswer, since the broker may have taken it. A helper that never started asked nothing, and a
// broker that refused said so: both keep their own words.
func TestLostAnswerToARequest(t *testing.T) {
	real := alternateCall
	t.Cleanup(func() { alternateCall = real })
	for _, tc := range []struct {
		err  error
		lost bool
	}{
		{contracts.CheckUnavailable(context.DeadlineExceeded), true},
		{&pathcheck.RemoteError{Message: pathcheck.StartFailed}, false},
	} {
		alternateCall = func(context.Context, string, any, any) error { return tc.err }
		if _, err := alternateRemote(t.Context(), t.TempDir(), liveRun, "q-1", "/etc/hostname", false); !errors.Is(err, tc.err) || errors.Is(err, ErrNoAnswer) != tc.lost {
			t.Errorf("a stand-in file, %v: %v", tc.err, err)
		}
	}
	for _, tc := range []struct {
		err  error
		lost bool
	}{
		{context.DeadlineExceeded, true},
		{askproto.ErrNotPending, false},
	} {
		if err := noReply(tc.err); !errors.Is(err, tc.err) || errors.Is(err, ErrNoAnswer) != tc.lost {
			t.Errorf("the broker's %v: %v", tc.err, err)
		}
	}
}

// TestABrokerThatTookTheAnswerAndSaidNothing: Answer and Alternate are ErrNoAnswer against a broker that read the
// command and closed without a reply, as one whose run ends on that answer does. The same broker saying that the request
// is no longer pending refused it. A stand-in file goes through the real helper, as it does for the dashboard.
func TestABrokerThatTookTheAnswerAndSaidNothing(t *testing.T) {
	const ask = "q-0123456789abcdef0123456789abcd01"
	file := filepath.Join(t.TempDir(), "stand-in.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := &askproto.Response{Error: askproto.ErrNotPending.Error(), Code: askproto.CodeNotPending}
	for name, answer := range map[string]func(root string) error{
		"allow": func(root string) error {
			_, err := Answer(t.Context(), root, liveRun, ask, true, false)
			return err
		},
		"deny": func(root string) error {
			_, err := Answer(t.Context(), root, liveRun, ask, false, false)
			return err
		},
		"a stand-in file": func(root string) error {
			_, err := Alternate(t.Context(), root, liveRun, ask, file, false)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, reply := range []*askproto.Response{nil, gone} {
				root, dir := liveDir(t, `"tier":"landlock","command":["sh"],"record_minor":26`)
				took := brokerHere(t, dir, reply)
				err := answer(root)
				if cmd := took(); cmd.Action != askproto.ActionAnswer || cmd.AskID != ask {
					t.Fatalf("the broker read %+v, and the answer was %v", cmd, err)
				}
				if err == nil || errors.Is(err, ErrNoAnswer) != (reply == nil) {
					t.Errorf("a broker that replied %+v: %v", reply, err)
				}
				if reply != nil && !strings.Contains(err.Error(), "no longer pending") {
					t.Errorf("the refusal lost its words: %v", err)
				}
			}
		})
	}
}

// brokerHere serves one exchange on dir's approval socket from this process, which holds the run's lock as its launcher
// does: it reads the command and sends reply, or closes when reply is nil. The function it returns ends the service and
// gives the command that was read, one that names nothing when none was.
func brokerHere(t *testing.T, dir string, reply *askproto.Response) func() askproto.Command {
	t.Helper()
	holdRunLock(t, dir)
	start, err := runlock.StartBootNS(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ledger.LockFile), []byte(runlock.LockInfo{PID: os.Getpid(), StartBootNS: start}.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, addr, err := askclient.OpenSocketDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: addr, Net: "unixpacket"})
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	took := make(chan askproto.Command, 1)
	go func() {
		var cmd askproto.Command
		defer func() { took <- cmd }()
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		hello, _ := json.Marshal(askproto.Response{Ready: strings.Repeat("a", askproto.NonceLen)})
		if _, err := c.Write(hello); err != nil {
			return
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		cmd, _ = askproto.DecodeCommand(buf[:n])
		if reply != nil {
			b, _ := json.Marshal(reply)
			_, _ = c.Write(b)
		}
	}()
	return func() askproto.Command {
		_ = l.Close() // the exchange is over: an accept that still waits has nobody to wait for
		return <-took
	}
}
