// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTheLinkedFolderDoesNotHideThePersonsRules: in the folder the person linked the name to, the name is their rules,
// whatever the folder holds. Where the link is to another folder, is one others may write, or is not there, the folder
// is looked at as everywhere.
func TestTheLinkedFolderDoesNotHideThePersonsRules(t *testing.T) {
	other := t.TempDir()
	program := func(l *layout) { l.put("shop", "\x7fELF") }
	for _, tc := range []struct {
		name string
		link func(l *layout) string // the folder the link names, "" for no link
		make func(l *layout)
		want string // the code of the refusal, "" for the person's rules
	}{
		{"a program", (*layout).here, program, ""},
		{"another framework's agent.yaml", (*layout).here, func(l *layout) { l.put(ProjectFile, "agents: [writer]\n") }, ""},
		{"an agent.yaml that is no YAML", (*layout).here, func(l *layout) { l.put(ProjectFile, "name: shop\nfoo: [\n") }, ""},
		{"an agent.yaml that leads out", (*layout).here, func(l *layout) { l.link(l.write(other, "x.yaml", "shop"), ProjectFile) }, ""},
		{"an agent.yaml of the name", (*layout).here, func(l *layout) { l.write(l.dir, ProjectFile, "shop") }, ""},
		{"an entry in .tego/agents", (*layout).here, func(l *layout) { l.write(l.dir, ".tego/agents/shop.yaml", "shop") }, ""},
		{"a broken entry in .tego/agents", (*layout).here, func(l *layout) { l.write(l.dir, ".tego/agents/shop.yaml", "other") }, ""},
		{"the person's rules are gone", (*layout).here, func(l *layout) {
			l.write(l.dir, ProjectFile, "other")
			if err := os.Remove(filepath.Join(l.user, AgentsDir, "shop.yaml")); err != nil {
				l.t.Fatal(err)
			}
		}, CodeNotFound},
		{"linked elsewhere, an agent.yaml of the name", func(*layout) string { return other }, func(l *layout) { l.write(l.dir, ProjectFile, "shop") }, CodeAmbiguous},
		{"linked elsewhere, a program", func(*layout) string { return other }, program, CodeAmbiguous},
		{"linked elsewhere, an agent.yaml", func(*layout) string { return other }, func(l *layout) { l.put(ProjectFile, "a: 1\n") }, CodeEntry},
		{"no link, a program", func(*layout) string { return "" }, program, CodeAmbiguous},
		{"a link others may write", (*layout).here, func(l *layout) {
			program(l)
			if err := os.Chmod(filepath.Join(l.user, AgentsDir, "shop"+ProjectExt), 0o666); err != nil {
				t.Fatal(err)
			}
		}, CodeAmbiguous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLayout(t)
			mine := l.write(l.user, filepath.Join(AgentsDir, "shop.yaml"), "shop")
			if dir := tc.link(l); dir != "" {
				if err := WriteProject(l.user, "shop", dir); err != nil {
					t.Fatal(err)
				}
			}
			tc.make(l)
			e, err := l.places.Resolve("shop")
			if tc.want != "" {
				if code(err) != tc.want {
					t.Fatalf("resolved %+v, %v; want %s", e, err, tc.want)
				}
				return
			}
			if err != nil || e.Path != mine || e.Registry != User {
				t.Fatalf("resolved %+v, %v; want %s", e, err, mine)
			}
		})
	}
}

func (l *layout) here() string { return l.dir }

// put writes a file of the working directory.
func (l *layout) put(rel, text string) {
	l.t.Helper()
	if err := os.WriteFile(filepath.Join(l.dir, rel), []byte(text), 0o755); err != nil {
		l.t.Fatal(err)
	}
}

// link makes a link in the working directory.
func (l *layout) link(target, rel string) {
	l.t.Helper()
	if err := os.Symlink(target, filepath.Join(l.dir, rel)); err != nil {
		l.t.Fatal(err)
	}
}

// TestAProjectLedAwayByOtherRules (ADR 0207): where the way to a name's folder goes through a link in the project of
// other rules, an agent there may have put it in the folder's place, and the name has no project. A link of the person's
// elsewhere on the way is followed, and two names may have one folder.
func TestAProjectLedAwayByOtherRules(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(rel string) string { return filepath.Join(base, rel) }
	user := at("registry")
	for _, dir := range []string{user, at("registry/" + AgentsDir), at("mono/web"), at("private"), at("other")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := func(to, rel string) {
		t.Helper()
		if err := os.RemoveAll(at(rel)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(at(to), at(rel)); err != nil {
			t.Fatal(err)
		}
	}
	link("mono", "short") // the person's own
	p := Places{User: user, UID: os.Getuid()}
	rules := func(projects map[string]string) {
		t.Helper()
		old, _ := filepath.Glob(filepath.Join(user, AgentsDir, "*"))
		for _, f := range old {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
		for name, dir := range projects {
			if err := os.WriteFile(filepath.Join(user, AgentsDir, name+".yaml"), []byte("version: 0\nname: "+name+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := WriteProject(user, name, at(dir)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		what  string
		led   bool // mono/web is a link to private
		rules map[string]string
		gone  string            // the name that has no project
		want  map[string]string // Projects
	}{
		{"a folder", false, map[string]string{"mono": "mono", "web": "mono/web"}, "", map[string]string{"mono": "mono", "web": "mono/web"}},
		{"by a link of the person's", false, map[string]string{"mono": "mono", "web": "short/web"}, "", map[string]string{"mono": "mono", "web": "mono/web"}},
		{"two names for one folder", false, map[string]string{"one": "mono", "two": "short"}, "", map[string]string{"one": "mono", "two": "mono"}},
		{"a link the other agent may have made", true, map[string]string{"mono": "mono", "web": "mono/web"}, "web", map[string]string{"mono": "mono"}},
		{"by a link of the person's to such a link", true, map[string]string{"mono": "mono", "web": "short/web"}, "web", map[string]string{"mono": "mono"}},
		{"no agent works beside it", true, map[string]string{"other": "other", "web": "mono/web"}, "", map[string]string{"other": "other", "web": "private"}},
	} {
		if c.led {
			link("private", "mono/web")
		}
		rules(c.rules)
		want := make(map[string]string)
		for name, dir := range c.want {
			want[name] = at(dir)
		}
		if got := p.Projects(); !maps.Equal(got, want) {
			t.Errorf("%s: projects %q, want %q", c.what, got, want)
		}
		if got := p.OtherWork(""); len(got) != len(c.rules) {
			t.Errorf("%s: work in %q", c.what, got) // wherever the links lead
		}
		for name, dir := range c.rules {
			switch got, err := p.ProjectOf(name); {
			case name != c.gone && (err != nil || got != at(dir)):
				t.Errorf("%s: %s is in %q, %v", c.what, name, got, err)
			case name == c.gone && (!errors.Is(err, ErrProjectGone) || !strings.Contains(err.Error(), "the link "+at("mono/web")+", which an agent under the rules mono may have made")):
				t.Errorf("%s: %s is in %q, %v", c.what, name, got, err)
			}
		}
	}
}

// TestWhatRulesGiveOutsideTheirProject (ADR 0207): a folder that rules give outside of their project is one their agent
// may put a link in, so a project reached through that link has none, as in the project itself.
func TestWhatRulesGiveOutsideTheirProject(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(rel string) string { return filepath.Join(home, rel) }
	user := at("registry")
	for _, dir := range []string{at("registry/" + AgentsDir), at("mono/out"), at("shared/deep"), at("private"), at("big")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range map[string]string{"shared/deep/web": "private", "short": "shared", "mono/led": "big"} {
		if err := os.Symlink(at(to), at(from)); err != nil {
			t.Fatal(err)
		}
	}
	p := Places{User: user, UID: os.Getuid(), Home: home}
	write := func(name, text, project string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(user, AgentsDir, name+".yaml"), []byte("version: 0\nname: "+name+"\n"+text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteProject(user, name, project); err != nil {
			t.Fatal(err)
		}
	}
	write("web", "", at("shared/deep/web"))
	for _, c := range []struct {
		fs    string
		given []string // outside of ~/mono
	}{
		{"", nil},
		{"fs: {write: [./, ./out/, '" + at("mono/out") + "']}\n", nil},
		{"fs: {write: [./, ~/shared/]}\n", []string{at("shared")}},
		{"fs: {write: ['" + at("shared/deep") + "']}\n", []string{at("shared/deep")}},
		{"fs: {write: [./, ../shared/]}\n", []string{at("shared")}},
		{"fs: {write: [./, ~/short/]}\n", []string{at("shared")}},
		{"fs: {write: [./led/]}\n", []string{at("big")}},
		{"fs: {write: [./], ask: [~/shared/]}\n", []string{at("shared")}},
		{"fs: {write: [./], ask: ['~/shared/*.md']}\n", []string{at("shared")}},
		{"fs: {write: ['~']}\n", []string{home}},
		{"fs: {write: [~/]}\n", []string{home}},
		{"fs: {write: [./, ~/gone/]}\n", nil},
		{"fs: {read: [~/shared/], deny_write: [~/shared/]}\n", nil},
		{"fs: 3\n", nil},
	} {
		write("mono", c.fs, at("mono"))
		var given []string
		for _, w := range p.OtherWork("web") {
			if w.Rules != "mono" {
				t.Errorf("%s: %v", c.fs, w)
			}
			if w.Dir != at("mono") {
				given = append(given, w.Dir)
			}
		}
		if !slices.Equal(given, c.given) {
			t.Errorf("%s: gives %q, want %q", c.fs, given, c.given)
		}
		covers := slices.ContainsFunc(c.given, func(dir string) bool { return strings.HasPrefix(at("shared/deep"), dir) })
		if _, err := p.ProjectOf("web"); errors.Is(err, ErrProjectGone) != covers {
			t.Errorf("%s: web's project: %v", c.fs, err)
		}
	}
}

// TestReadOnce: a list of many names behind one link reads the other rules once, not once for each name.
func TestReadOnce(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(home, "registry")
	if err := os.MkdirAll(filepath.Join(user, AgentsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "disk", "bot"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "disk"), filepath.Join(home, "code")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(user, AgentsDir, "bot.yaml"), []byte("version: 0\nname: bot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteProject(user, "bot", filepath.Join(home, "code", "bot")); err != nil {
		t.Fatal(err)
	}
	p := Places{User: user, UID: os.Getuid(), Home: home}
	once := p.ReadOnce()
	if dir, err := once.ProjectOf("bot"); dir == "" || err != nil {
		t.Fatalf("%q, %v", dir, err)
	}
	// Rules made since, which would lead the project away.
	if err := os.WriteFile(filepath.Join(user, AgentsDir, "all.yaml"), []byte("version: 0\nname: all\nfs: {write: ['~']}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := once.ProjectOf("bot"); err != nil {
		t.Errorf("the other rules were read again: %v", err)
	}
	if _, err := p.ProjectOf("bot"); !errors.Is(err, ErrProjectGone) {
		t.Errorf("without ReadOnce: %v", err)
	}
}

// TestProjectLink: no link is no project; a written link reads back; a link to a folder that is gone, a link anyone
// else may write, and a link that is not an absolute folder are refused, each naming tego setup or the trust rule.
func TestProjectLink(t *testing.T) {
	user := t.TempDir()
	if err := os.Chmod(user, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(user, AgentsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	p := Places{User: user, UID: os.Getuid()}
	if dir, err := p.ProjectOf("lab"); err != nil || dir != "" {
		t.Fatalf("no link: %q, %v", dir, err)
	}
	project := t.TempDir()
	if err := WriteProject(user, "lab", project); err != nil {
		t.Fatal(err)
	}
	if dir, err := p.ProjectOf("lab"); err != nil || dir != project {
		t.Fatalf("written link: %q, %v; want %q", dir, err, project)
	}
	link := filepath.Join(user, AgentsDir, "lab"+ProjectExt)
	if fi, err := os.Stat(link); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("link mode: %v, %v", fi, err)
	}

	gone := filepath.Join(t.TempDir(), "gone")
	if err := WriteProject(user, "lab", gone); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProjectOf("lab"); err == nil || !strings.Contains(err.Error(), "is gone") {
		t.Errorf("a link to a missing folder: %v", err)
	}

	if err := os.WriteFile(link, []byte("relative/dir\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProjectOf("lab"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("a relative link: %v", err)
	}

	if err := WriteProject(user, "lab", project); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(link, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProjectOf("lab"); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Errorf("a link others may write: %v", err)
	}
}
