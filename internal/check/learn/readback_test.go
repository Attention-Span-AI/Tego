// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// oddName is a name with characters that do not print as themselves on one line, and with the ones YAML quotes.
const oddName = "a\nb # 'c' \"d\": e\rf\u2028g\u0085h\x1b[8m"

// A comment that names something of the record is one line: the file loads, its rules are the proposal's items, and no
// control character of a name is in it.
func TestANameInACommentStaysInIt(t *testing.T) {
	const state = "/home/u/.tego"
	o := Options{Workspace: ws, StateDirs: []string{state}}
	cases := map[string]func(r *run){
		"a folder of tego's own state": func(r *run) { r.open(state+"/"+oddName+"/x", wronly|creat) },
		"a folder of the workspace":    func(r *run) { r.open(ws+"/"+oddName+"/x", wronly|creat) },
		"a folder outside it":          func(r *run) { r.open("/opt/"+oddName+"/x", wronly|creat) },
		"a session's temporary folder": func(r *run) { r.open("/tmp/nix-shell"+oddName+"/x", wronly|creat) },
		"a program":                    func(r *run) { r.exec(11, "/opt/"+oddName) },
		"a program of the workspace":   func(r *run) { r.open(ws+"/"+oddName, wronly|creat); r.exec(11, ws+"/"+oddName) },
		"a unix socket":                func(r *run) { r.net("unix", "unix:/opt/"+oddName) },
		"an address":                   func(r *run) { r.net("tcp", oddName) },
		"a protocol":                   func(r *run) { r.net(oddName, "x") },
		"a raw socket":                 func(r *run) { r.net("raw", oddName) },
		"a secret beside a send":       func(r *run) { r.read("/home/u/.ssh/id_" + oddName); r.sent(sink, "") },
		"the end's reason": func(r *run) {
			r.add(record.KindRunEnd, "", record.RunEndPayload{Reason: oddName})
		},
	}
	for name, act := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRun(t, ws, "agent")
			r.exec(10, "/usr/bin/agent")
			r.open(ws+"/out/a", wronly|creat)
			act(r)
			p := r.propose(o)
			text, err := p.Text()
			if err != nil {
				t.Fatalf("%v\n%s", err, p.render())
			}
			if i := strings.IndexFunc(text, func(r rune) bool { return r != '\n' && (unicode.IsControl(r) || record.Invisible(r)) }); i >= 0 {
				t.Errorf("a control character is in the text: %q", text[max(0, i-20):min(len(text), i+20)])
			}
			c := load(t, text)
			if !slices.Equal(c.FS.Write, values(p.Write)) || !slices.Equal(c.Exec.Allow, values(p.Exec)) || !slices.Equal(c.Net.Allow, values(p.Net)) {
				t.Errorf("the file grants %q, %q, %q, the proposal lists %q, %q, %q\n%s",
					c.FS.Write, c.Exec.Allow, c.Net.Allow, values(p.Write), values(p.Exec), values(p.Net), text)
			}
		})
	}
}

// The names of the run itself (its agent, its workspace) and the reason the names of programs could not be checked are
// one line each too.
func TestTheRunsOwnNamesStayInTheirComments(t *testing.T) {
	r := newRun(t, "/work/"+oddName, "agent")
	r.exec(10, "/usr/bin/agent")
	r.open("/opt/x/a", wronly|creat)
	for _, e := range r.events {
		e.Agent = oddName
	}
	p := r.propose(Options{})
	p.ExecNote = oddName
	c := load(t, p.Contract())
	if len(c.FS.Write) != 0 || c.FS.DenyRead != nil || len(c.Exec.Allow) != 0 {
		t.Errorf("fs %+v, exec %+v\n%s", c.FS, c.Exec, p.render())
	}
}

// The command is the run's own words, whatever they hold: a script of several lines loads back as it was typed.
func TestTheCommandLoadsBackAsItWas(t *testing.T) {
	command := []string{"/bin/sh", "-c", "echo 'a: b' # c\n\techo \"d\"\n", oddName}
	r := newRun(t, ws, command...)
	r.exec(10, "/bin/sh")
	if c := load(t, r.propose(Options{}).Contract()); !slices.Equal(c.Command, command) {
		t.Errorf("command = %q, want %q", c.Command, command)
	}
	// The schema takes no empty word, so the file names the program alone and says so.
	r = newRun(t, ws, "agent", "-p", "")
	r.exec(10, "/usr/bin/agent")
	text := r.propose(Options{}).Contract()
	if c := load(t, text); !slices.Equal(c.Command, []string{"agent"}) || !strings.Contains(text, "had an empty word") {
		t.Errorf("command = %q\n%s", c.Command, text)
	}
}

// Whatever a command's words and a folder's name are made of, the file reads back: the check must never refuse a
// proposal for how the YAML library or the renderer spells a character.
func TestAnyNameReadsBack(t *testing.T) {
	odd := []string{"a", " ", "  ", "\n", "\r", "\t", "#", " #", ":", ": ", "'", `"`, `\`, "- ", "-", "&", "*", "!", "|", ">", "%", "@", "`", "{", "}",
		"[", "]", ",", "?", "~", "null", "0x1", "<<", "\x1b", "\x01", "\x7f", "\u0085", "\u00a0", "\u2028", "\u202e", "\ufeff", "\ufffd", "é", "\U0001f600",
		"\x08", "\x0b", "\x1f", "\u0080", "\u0084", "\u0086", "\u009f", "\ue000", "\ufffe", "\uffff", "\U0001fffe", "\U0010ffff"}
	rnd := rand.New(rand.NewPCG(1, 2))
	word := func() string {
		var b strings.Builder
		for range 1 + rnd.IntN(8) {
			b.WriteString(odd[rnd.IntN(len(odd))])
		}
		return b.String()
	}
	for range 2000 {
		command, folder := []string{"agent", word() + "x", word() + "x"}, word()
		r := newRun(t, ws, command...)
		r.open(ws+"/"+folder+"/f", wronly|creat)
		r.open("/tmp/nix-shell"+word()+"/f", wronly|creat)
		p := r.propose(Options{})
		text, err := p.Text()
		if err != nil {
			t.Fatalf("command %q, folder %q: %v", command, folder, err)
		}
		c, _, err := agent.LoadBytes("p.yaml", []byte(text), nil)
		if err != nil || !slices.Equal(c.Command, command) || !slices.Equal(c.FS.Write, values(p.Write)) {
			t.Fatalf("command %q, folder %q: %v\n%s", command, folder, err, text)
		}
	}
}

// Every character there is may stand in a record's text: a comment that holds it loads. The reader is asked itself, so
// its own table of the characters a file may hold decides, not a copy of it here.
func TestEveryCharacterLoadsInAComment(t *testing.T) {
	const head = "version: 0\nname: x\ncommand: [\"/bin/sh\"]\n"
	for first := rune(0); first <= unicode.MaxRune; first += 0x8000 {
		var b strings.Builder
		b.WriteString(head)
		for r := first; r < first+0x8000; r += 64 {
			var name strings.Builder
			for c := r; c < r+64; c++ {
				name.WriteRune(c) // a surrogate becomes U+FFFD
			}
			comment(&b, "# ", name.String())
			writeEntry(&b, "# ", "# ", name.String())
		}
		if _, ds, err := agent.LoadBytes("p.yaml", []byte(b.String()), nil); err != nil {
			t.Errorf("a character of %U to %U: %v %v", first, first+0x7fff, err, ds)
		}
	}
}

// A text whose rules are not the proposal's items is never handed out, and neither is one that does not load.
func TestATextThatIsNotTheProposalIsRefused(t *testing.T) {
	r := newRun(t, ws, "agent")
	r.exec(10, "/usr/bin/agent")
	r.open(ws+"/out/a", wronly|creat)
	p := r.propose(Options{})
	if _, err := p.Text(); err != nil {
		t.Fatal(err)
	}
	var fault *ReadBackError
	for name, text := range map[string]string{
		"one more entry":  strings.Replace(p.render(), "  write:\n", "  write:\n    - \"/srv\"\n", 1),
		"one more key":    strings.Replace(p.render(), "\nfs:\n", "\nfs:\n  deny_read: []\n", 1),
		"one entry fewer": strings.Replace(p.render(), "    - \""+ws+"/out/\"", "    # - \""+ws+"/out/\"", 1),
	} {
		if err := p.readsBack(text); !errors.As(err, &fault) {
			t.Errorf("%s: %v:\n%s", name, err, text)
		}
	}
	p.Exec = append(p.Exec, Item{Value: ""}) // an entry the loader refuses
	text, err := p.Text()
	if text != "" || !errors.As(err, &fault) || !strings.Contains(err.Error(), "a fault in Tego") {
		t.Errorf("a file that does not load was handed out: %v\n%s", err, text)
	}
}
