// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestAskSaysWhatAYesCovers: every form of tego ask that shows the removal or the move of a file says that a yes covers the
// file's create too, and none says so of a question that does not cover it.
func TestAskSaysWhatAYesCovers(t *testing.T) {
	const id = "r-3f9c2a1b-0dllq06ts7400-k7m2pq"
	for _, req := range []ask.Request{
		{Op: record.FSUnlink, Target: "/w/out/a.txt", CoversCreate: true},
		{Op: record.FSRename, Target: "/w/out/a.txt", Target2: "/w/out/a.txt.orig", CoversCreate: true},
		{Op: record.FSUnlink, Target: "/w/out/link"},
	} {
		t.Run(req.Op+" "+req.Target, func(t *testing.T) {
			req.Rule, req.Hold, req.PID, req.TID = "fs.ask[./out/]", ask.HoldMutation, os.Getpid(), os.Getpid()
			dir, broker := newCLIBroker(t, id, func(ask.Event) error { return nil })
			go func() { _, _ = broker.Request(t.Context(), req) }()
			askID := pendingAskID(t, id, dir)

			shown := map[string]string{}
			for name, one := range map[string]string{"the list": "", "one question": askID} {
				var out, errs bytes.Buffer
				if code := askAt(t.Context(), "ask", id, dir, one, false, false, false, "", &out, &errs); code != 0 {
					t.Fatalf("%s: exit %d %s", name, code, &errs)
				}
				shown[name] = out.String()
			}
			pending, err := ask.ListFor(context.Background(), dir, os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			var across bytes.Buffer
			if err := writePendingAcross(&across, "/runs", false, []askPending{{Run: id, Pending: pending}}, 1); err != nil {
				t.Fatal(err)
			}
			shown["the list of every run"] = across.String()
			shown["the list of standing answers"] = standingLine(askproto.StandingItem{AskID: askID, Kind: askproto.StandingAnswer, Approved: true,
				Op: req.Op, Rule: req.Rule, Target: req.Target, Target2: req.Target2, CoversCreate: req.CoversCreate})

			for name, text := range shown {
				if want := record.CoversCreateWords(req.Op, true); strings.Contains(text, "("+want+")") != req.CoversCreate {
					t.Errorf("%s says it %v, want %v:\n%s", name, !req.CoversCreate, req.CoversCreate, text)
				}
			}
		})
	}
}

// TestAskNamesTheHostOfAHeldConnection: a program connects to an address, and a person decides about a host. Every form of
// tego ask shows the host the rule names with the address, and says when the question is about UDP.
func TestAskNamesTheHostOfAHeldConnection(t *testing.T) {
	const id = "r-3f9c2a1b-0dllq06ts7400-k7m2pq"
	for _, tc := range []struct{ rule, target, want string }{
		{"net[tcp://www.example.com:443]", "192.0.2.7:443", " www.example.com:443 (192.0.2.7)\n"},
		{"net[www.example.com:443]", "udp://192.0.2.7:443", " www.example.com:443 (192.0.2.7, UDP)\n"},
		{"net[tcp://192.0.2.7:443]", "192.0.2.7:443", " 192.0.2.7:443\n"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			req := ask.Request{Op: "connect", Target: tc.target, Rule: tc.rule, Hold: "connect", PID: os.Getpid(), TID: os.Getpid()}
			dir, broker := newCLIBroker(t, id, func(ask.Event) error { return nil })
			go func() { _, _ = broker.Request(t.Context(), req) }()
			askID := pendingAskID(t, id, dir)
			shown := map[string]string{}
			for name, one := range map[string]string{"the list": "", "one question": askID} {
				var out, errs bytes.Buffer
				if code := askAt(t.Context(), "ask", id, dir, one, false, false, false, "", &out, &errs); code != 0 {
					t.Fatalf("%s: exit %d %s", name, code, &errs)
				}
				shown[name] = out.String()
			}
			pending, err := ask.ListFor(context.Background(), dir, os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			var across bytes.Buffer
			if err := writePendingAcross(&across, "/runs", false, []askPending{{Run: id, Pending: pending}}, 1); err != nil {
				t.Fatal(err)
			}
			shown["the list of every run"] = across.String()
			for name, text := range shown {
				if !strings.Contains(text, tc.want) {
					t.Errorf("%s has no line that ends in %q:\n%s", name, tc.want, text)
				}
			}
		})
	}
}
