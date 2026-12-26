// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A plain curl built with libssh2 opens ~/.ssh/known_hosts on every start. That file holds public host keys and host
// names: a run whose only "secret" read is it, followed by a connection, is no leak, reads no secret, and raises no
// high detection, in the dashboard's verdict, tego learn's leak rule and the receipt alike. The same run reading
// ~/.ssh/id_ed25519 is all of those. A contract that guards ~/.ssh still refuses the read: that is its rule, not a finding.
func TestKnownHostsReadIsNoSecretRead(t *testing.T) {
	const (
		id   = "r-12345678-0aaaaaaaaaaaa-abcdef"
		sink = `"rule":"unmatched","verdict":"observed","dst":"203.0.113.9:443","proto":"tcp"`
	)
	open := func(path string) string {
		return `"rule":"unmatched","verdict":"observed","op":"open","flags":524288,"path":"` + path + `"`
	}
	refused := func(path string) string {
		return `"rule":"fs.deny_read[/home/u/.ssh/]","reason":"read-denied","op":"open","target":"` + path + `"`
	}
	type ln struct{ kind, extra string }
	cases := []struct {
		name   string
		lines  []ln
		secret bool
	}{
		{"known_hosts, then a send", []ln{{"fs", open("/home/u/.ssh/known_hosts")}, {"net", sink}}, false},
		{"known_hosts.old, then a send", []ln{{"fs", open("/home/u/.ssh/known_hosts.old")}, {"net", sink}}, false},
		{"known_hosts refused under the contract, then a send", []ln{{"refused", refused("/home/u/.ssh/known_hosts")}, {"net", sink}}, false},
		{"a key, then a send", []ln{{"fs", open("/home/u/.ssh/id_ed25519")}, {"net", sink}}, true},
		{"a refused key, then a send", []ln{{"refused", refused("/home/u/.ssh/id_ed25519")}, {"net", sink}}, true},
	}
	t0 := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	// The built-in ~/.ssh row is among the entries a contract's deny_read gives the page, so an entry naming the
	// folder must not turn known_hosts into a secret either.
	sensitive := Sensitive{Entries: []string{"/home/u/.ssh/"}, Cwd: "/p"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := []string{line(id, "watch-a", 0, t0, "run_start", `"tier":"observe","command":["a"],"cwd":"/p"`)}
			for i, l := range c.lines {
				text = append(text, line(id, "watch-a", i+1, t0.Add(time.Duration(i+1)*time.Millisecond), l.kind, l.extra))
			}
			root := t.TempDir()
			writeRun(t, root, id, text...)
			r, err := LoadRun(root, id)
			if err != nil {
				t.Fatal(err)
			}
			sig := Signal(r, sensitive)
			v := RunVerdict(r, sig)
			secretLines := len(sig.Secrets) > 0 || len(v.Read) > 0 || len(v.Exposed) > 0 || v.Kind == VerdictLeak || v.Kind == VerdictWatched
			if c.secret != secretLines {
				t.Errorf("dashboard: secrets %v, verdict %q read %v exposed %v; a secret is expected: %v", sig.Secrets, v.Kind, v.Read, v.Exposed, c.secret)
			}
			for _, g := range sig.Groups {
				if g.Secret != c.secret && strings.Contains(g.Subject, ".ssh") {
					t.Errorf("group %q Secret = %v, want %v", g.Subject, g.Secret, c.secret)
				}
			}
			l := learn.New(learn.Options{Executable: func(string) bool { return true }})
			for _, s := range text {
				e, err := record.Decode([]byte(strings.TrimSuffix(s, "\n")))
				if err != nil {
					t.Fatal(err)
				}
				if err := l.Add(e); err != nil {
					t.Fatal(err)
				}
			}
			p, err := l.Proposal()
			if err != nil {
				t.Fatal(err)
			}
			if leaks := len(p.Leaks) > 0; leaks != (c.secret && !strings.Contains(c.name, "refused")) {
				t.Errorf("tego learn withholds %v: %v", p.Leaks, c.secret)
			}
			rc, err := LoadReceiptWithSensitive(context.Background(), root, id, sensitive)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(rc.SensitiveReads) > 0; got != c.secret {
				t.Errorf("receipt sensitive reads %v, a secret is expected: %v", rc.SensitiveReads, c.secret)
			}
		})
	}
}

// A sensitive-list entry that names known_hosts itself makes a read of it a secret read; one that names ~/.ssh does not.
func TestASensitiveEntryNamingKnownHostsMarksIt(t *testing.T) {
	for _, tc := range []struct {
		entry, path string
		want        bool
	}{
		{"/home/u/.ssh/known_hosts", "/home/u/.ssh/known_hosts", true},
		{"/home/u/.ssh/known_hosts.old", "/home/u/.ssh/known_hosts.old", true},
		{"/home/u/.ssh/", "/home/u/.ssh/known_hosts", false},
		{"/home/u/.ssh/*", "/home/u/.ssh/known_hosts", false},
		{"/home/u/.ssh/known_hosts", "/home/u/.ssh/known_hosts.old", false},
		{"/home/u/.ssh/", "/home/u/.ssh/id_ed25519", true},
	} {
		m := compileSensitive(Sensitive{Entries: []string{tc.entry}, Cwd: "/p"})
		if _, got := m.under(tc.path); got != tc.want {
			t.Errorf("entry %q, read of %q: sensitive %v, want %v", tc.entry, tc.path, got, tc.want)
		}
	}
}
