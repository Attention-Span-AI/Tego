// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestAWriteEntryIsNotLedOutByTheAgent (ADR 0207): the next run is not given what a link leads to, when a run before it
// could have made the link. A link that leads to what the agent may write anyway, or that only the person can change,
// stays usable.
func TestAWriteEntryIsNotLedOutByTheAgent(t *testing.T) {
	const chosen, folder = "is a link an agent may change", "never through a link"
	for name, c := range map[string]struct {
		write string
		links map[string]string // by name in the project: what it leads to
		want  string            // in the refusal; "" compiles
	}{
		"a folder of the project's tools":    {"./, ./node_modules/", map[string]string{"node_modules": "@"}, chosen},
		"a file":                             {"./, ./out.log", map[string]string{"out.log": "@/a"}, chosen},
		"a folder on the way":                {"./, ./x/sub/", map[string]string{"x": "@"}, chosen},
		"a link to a link":                   {"./, ./node_modules/", map[string]string{"node_modules": "out/nm", "out/nm": "@"}, chosen},
		"two links to one folder":            {"./, ./a/, ./b/", map[string]string{"a": "@", "b": "@"}, chosen},
		"a link in a narrower folder":        {"./out/, ./out/nm/", map[string]string{"out/nm": "@"}, chosen},
		"its own folder":                     {"./out/up/", map[string]string{"out/up": ".."}, chosen},
		"the agent's own folder":             {"./, ./.tego/claude/", map[string]string{".tego/claude": "@"}, folder},
		"the agent's own folder, read-only":  {"./.tego/claude/", map[string]string{".tego/claude": "@"}, folder},
		"the .tego folder":                   {"./.tego/claude/", map[string]string{".tego": "@"}, folder},
		"inside the project":                 {"./, ./node_modules/", map[string]string{"node_modules": "out"}, ""},
		"to a folder the rules name":         {"./, ./node_modules/, @/", map[string]string{"node_modules": "@"}, ""},
		"beneath a folder the rules name":    {"./, ./node_modules/, @/", map[string]string{"node_modules": "@/sub"}, ""},
		"only the person can change it":      {"./node_modules/", map[string]string{"node_modules": "@"}, ""},
		"a question names the place anyway":  {"./], ask: [./node_modules/", map[string]string{"node_modules": "@"}, ""},
		"a real folder in place of the link": {"./, ./out/", nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			outside, work := filepath.Join(f.root, "outside"), filepath.Join(f.root, "work") // the rules lie in neither
			for _, d := range []string{filepath.Join(outside, "sub"), filepath.Join(work, "out"), filepath.Join(work, ".tego")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for at, to := range c.links {
				at = filepath.Join(work, at)
				if err := os.RemoveAll(at); err != nil {
					t.Fatal(err)
				}
				mustSymlink(t, strings.ReplaceAll(to, "@", outside), at)
			}
			f.file(filepath.Join(outside, "a"), "x", 0o644)
			_, ds, err := f.compileErr(f.load("version: 0\nname: a\ncommand: [python]\nfs: {write: ["+strings.ReplaceAll(c.write, "@", outside)+"]}\n"), WithCwd(work))
			switch out := render(ds); {
			case c.want == "" && err != nil:
				t.Errorf("refused: %s", out)
			case c.want != "" && (err == nil || !strings.Contains(out, c.want)):
				t.Errorf("want a refusal with %q: %v\n%s", c.want, err, out)
			}
		})
	}
}

// TestALinkOfTheAgentsOpensNothing (ADR 0207): an entry that names a protected place opens it, which is how a person lets
// an agent write there. An entry that only leads there, by a link a run before left in a folder it may write, opens
// nothing: every answer stays what it was with a real folder in the link's place.
func TestALinkOfTheAgentsOpensNothing(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.root, "work")
	for name, text := range map[string]string{
		".env": "SECRET=1\n", ".vscode/tasks.json": "{}", ".git/HEAD": "ref: refs/heads/main\n", ".git/config": "[core]\n",
		".git/hooks/a.sample": "x", ".git/objects/a": "", ".git/refs/a": "", "keep/sub/a": "x", "secrets/sub/a": "x", "src/a": "x",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(work, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(work, name), text, 0o600)
	}
	contract := f.load("version: 0\nname: a\ncommand: [python]\nfs: {write: [./, ./tools/], deny_write: [./keep/], deny_read: [./secrets/]}\n")
	asks := []struct {
		kind    ActionKind
		path    string
		refused bool
	}{
		{ActionFSRead, ".env", true}, {ActionFSWrite, ".vscode/tasks.json", true}, {ActionFSWrite, ".git/hooks/pre-commit", true},
		{ActionFSWrite, ".git/config", true}, {ActionFSWrite, "keep/sub/a", true}, {ActionFSRead, "secrets/sub/a", true},
		{ActionFSWrite, "src/a", false}, {ActionFSRead, "src/a", false},
	}
	tools := filepath.Join(work, "tools")
	for _, to := range []string{"", ".env", ".vscode", ".git/hooks", ".git/config", ".git", "keep/sub", "keep", "secrets/sub", "secrets", "src"} {
		if err := os.RemoveAll(tools); err != nil {
			t.Fatal(err)
		}
		if to == "" {
			if err := os.Mkdir(tools, 0o755); err != nil {
				t.Fatal(err)
			}
		} else {
			mustSymlink(t, to, tools)
		}
		rt, ds, err := f.compileErr(contract, WithCwd(work))
		if err != nil {
			t.Fatalf("tools -> %q: %s", to, render(ds))
		}
		if said := strings.Contains(render(ds), "is a link an agent may change, so the entry is left out"); said != (to != "") {
			t.Errorf("tools -> %q: the note about the link: %v\n%s", to, said, render(ds))
		}
		for _, q := range asks {
			for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierBPFLSM} {
				got := rt.Evaluate(Action{Kind: q.kind, Path: filepath.Join(work, q.path)}, tier)
				if refused := got.Verdict != VerdictAllow; refused != q.refused {
					t.Errorf("tools -> %q: %s of %s at %s: %s by %s", to, q.kind, q.path, tier, got.Verdict, got.Rule)
				}
			}
		}
	}
}

// TestALinkWhereAnotherAgentMayWrite (ADR 0207): rules narrower than the folder they are for leave its links to the
// person, but an agent under other rules may work there, and this one may after a yes.
func TestALinkWhereAnotherAgentMayWrite(t *testing.T) {
	for name, c := range map[string]struct {
		rules   string
		others  []string // the projects of other rules, by their place in the home
		refused string
	}{
		"nobody else works there":         {"fs: {write: [./out/]}", nil, ""},
		"other rules, elsewhere":          {"fs: {write: [./out/]}", []string{"elsewhere"}, ""},
		"other rules for the folder":      {"fs: {write: [./out/]}", []string{"work"}, "one run would choose what the next may write"},
		"other rules for a folder above":  {"fs: {write: [./out/]}", []string{"elsewhere", "."}, "one run would choose what the next may write"},
		"after a yes":                     {"fs: {write: [./out/], ask: [./]}", nil, "one run would choose what the next may write"},
		"the place itself":                {"fs: {write: [~/outside/]}", []string{"work"}, ""},
		"a program, other rules":          {"exec: {allow: [python, ./tools/]}", []string{"work"}, "one run would choose what the next may read"},
		"a program, nobody else":          {"exec: {allow: [python, ./tools/]}", nil, ""},
		"a socket, other rules":           {"net: {allow: ['unix:~/work/out/s.sock']}", []string{"work"}, "one run would choose what the next may connect to"},
		"a socket, the agent's own link":  {"fs: {write: [./]}\nnet: {allow: ['unix:~/work/out/s.sock']}", nil, "one run would choose what the next may connect to"},
		"a socket, nobody else":           {"net: {allow: ['unix:~/work/out/s.sock']}", nil, ""},
		"a socket in a folder it writes":  {"fs: {write: [./, ~/outside/]}\nnet: {allow: ['unix:~/work/out/s.sock']}", nil, ""},
		"a socket by no link of anyone's": {"fs: {write: [./]}\nnet: {allow: ['unix:~/outside/s.sock']}", []string{"work"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			outside, work := filepath.Join(f.home, "outside"), filepath.Join(f.home, "work")
			for _, d := range []string{outside, work, filepath.Join(f.home, "elsewhere"), filepath.Join(f.home, ".ssh")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			f.file(filepath.Join(outside, "s.sock"), "", 0o600)
			f.file(filepath.Join(f.home, ".ssh", "id"), string(elf64("/lib64/ld-fake.so.2", 1)), 0o755)
			mustSymlink(t, outside, filepath.Join(work, "out"))
			mustSymlink(t, filepath.Join(f.home, ".ssh"), filepath.Join(work, "tools"))
			asked := 0
			others := func() (places []WorkPlace) {
				asked++
				for _, o := range c.others {
					places = append(places, WorkPlace{Rules: "bot", Dir: filepath.Join(f.home, o)})
				}
				return places
			}
			_, ds, err := f.compileErr(f.load("version: 0\nname: a\ncommand: [python]\ntier: landlock\n"+c.rules+"\n"), WithCwd(work), WithOtherWork(others))
			switch out := render(ds); {
			case c.refused == "" && err != nil:
				t.Errorf("refused: %s", out)
			case c.refused != "" && (err == nil || !strings.Contains(out, c.refused)):
				t.Errorf("want a refusal with %q: %v\n%s", c.refused, err, out)
			case c.refused != "" && strings.Contains(out, "an agent under the rules bot may change") != (c.others != nil):
				t.Errorf("the refusal names the wrong agent: %s", out)
			}
			if asked > 1 {
				t.Errorf("the other rules were read %d times", asked)
			}
		})
	}
}

// TestAProgramEntryIsNotLedToAHiddenPlace (ADR 0207): an exec entry carries read access at the no-root tier, so an entry
// that a link of the agent's leads to a place the rules hide is refused. Programs kept elsewhere stay reachable by a link.
func TestAProgramEntryIsNotLedToAHiddenPlace(t *testing.T) {
	for name, c := range map[string]struct {
		write, allow, at, to string
		refused              bool
	}{
		"a folder, to the keys":             {"./", "./tools/", "tools", "~/.ssh", true},
		"a folder, into the keys":           {"./", "./tools/", "tools", "~/.ssh/old", true},
		"a folder, to the home":             {"./", "./tools/", "tools", "~", true},
		"a program, to a key":               {"./", "./tools/run", "tools/run", "~/.ssh/id", true},
		"a program through a linked folder": {"./", "./tools/id", "tools", "~/.ssh", true},
		"a program, to another":             {"./", "./tools/run", "tools/run", "~/bin/other", false},
		"a folder of programs":              {"./", "./tools/", "tools", "~/bin", false},
		"only the person can change it":     {"./src/", "./tools/", "tools", "~", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.root, "work")
			for _, d := range []string{filepath.Join(f.home, ".ssh", "old"), filepath.Join(f.home, "bin"), filepath.Join(work, "src"), filepath.Dir(filepath.Join(work, c.at))} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{".ssh/id", ".ssh/old/id", "bin/other"} {
				f.file(filepath.Join(f.home, name), string(elf64("/lib64/ld-fake.so.2", 1)), 0o755)
			}
			mustSymlink(t, strings.Replace(c.to, "~", f.home, 1), filepath.Join(work, c.at))
			_, ds, err := f.compileErr(f.load("version: 0\nname: a\ncommand: [python]\ntier: landlock\nfs: {write: ["+c.write+"]}\nexec: {allow: [python, "+c.allow+"]}\n"), WithCwd(work))
			switch out := render(ds); {
			case !c.refused && err != nil:
				t.Errorf("refused: %s", out)
			case c.refused && (err == nil || !strings.Contains(out, "one run would choose what the next may read")):
				t.Errorf("want a refusal: %v\n%s", err, out)
			}
		})
	}
}

// TestAHiddenPlaceNamedThroughALink: rules that hide or protect a place by the name of a link an agent may change are
// told to name the place itself.
func TestAHiddenPlaceNamedThroughALink(t *testing.T) {
	for entry, warned := range map[string]bool{
		"write: [./], deny_read: [./cfg/key]":        true,
		"write: [./], deny_read: ['./cfg/*']":        true,
		"write: [./], deny_read: [./key]":            true,
		"write: [./], deny_write: [./cfg/key]":       true,
		"write: [./], deny_read: [./real/key]":       false,
		"write: [./], deny_write: [./real/key]":      false,
		"write: [./real/], deny_read: [./cfg/key]":   false, // the link is in a folder only the person may change
		"write: [./real/], deny_read: [./real/key2]": true,
	} {
		t.Run(entry, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.root, "work")
			if err := os.MkdirAll(filepath.Join(work, "real"), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(work, "real", "key"), "x", 0o600)
			mustSymlink(t, "real", filepath.Join(work, "cfg"))
			mustSymlink(t, "real/key", filepath.Join(work, "key"))
			mustSymlink(t, "key", filepath.Join(work, "real", "key2"))
			_, ds, err := f.compileErr(f.load("version: 0\nname: a\ncommand: [python]\nfs: {"+entry+"}\n"), WithCwd(work))
			if err != nil {
				t.Fatal(render(ds))
			}
			if n := strings.Count(render(ds), "an agent may change that link"); (n == 1) != warned || n > 1 {
				t.Errorf("%d warnings, want one: %v\n%s", n, warned, render(ds))
			}
		})
	}
}

// TestAWriteEntrysPlaceIsNotReadTwice: the link that led an entry out may be a real folder again by the time the links
// are looked at, when another run works in the project. What counts is the place that was read, which is what is granted.
func TestAWriteEntrysPlaceIsNotReadTwice(t *testing.T) {
	f := newFixture(t)
	_, ds, _ := f.compileErr(f.load("version: 0\nname: a\ncommand: [python]\n"))
	if HasErrors(ds) {
		t.Fatal(render(ds))
	}
	k := &compiler{c: f.load("version: 0\nname: a\ncommand: [python]\n"), acc: outsideCompile}
	b := &fsBuilder{k: k, mt: &mountTable{}}
	b.writeLinks([]FSRule{
		{Path: f.project, Resolved: f.project, Raw: "./"},
		{Path: filepath.Join(f.project, "out"), Resolved: f.home, Raw: "./out/"},
	})
	if out := render(k.ds.list); !strings.Contains(out, f.home) || !strings.Contains(out, "may change") {
		t.Errorf("a place outside the project was granted: %s", out)
	}
}
