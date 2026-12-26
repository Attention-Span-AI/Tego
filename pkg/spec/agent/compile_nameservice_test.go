// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const testNSSwitch = `# /etc/nsswitch.conf
passwd:    files systemd   # local accounts
group:     files systemd
shadow:    files
hosts:     mymachines mdns4_minimal [NOTFOUND=return] files myhostname dns
services:  files
`

const nscdSocket = "/var/run/nscd/socket"

// nsswitchFile writes testNSSwitch under f.root and returns the option that makes compile read it.
func nsswitchFile(t *testing.T, f *fixture, content string) CompileOption {
	t.Helper()
	fh, err := os.CreateTemp(f.root, "nsswitch-*.conf")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	if _, err := fh.WriteString(content); err != nil {
		t.Fatal(err)
	}
	return withNSSwitch(fh.Name())
}

// ADR 0174 D13: the name-service daemon's socket stays refused by default, and a contract that admits it says so by name.
// An entry that reaches it gets a note naming what it lets the run ask and which sources of nsswitch.conf the daemon asks,
// as of this compile; nothing is allowed or refused differently.
func TestNameServiceEntryNamesWhatItReaches(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mkSocket(t, f.root, nscdSocket)
	opt := nsswitchFile(t, f, testNSSwitch)
	rt, ds := f.compile(f.load(builtinAllowContract("unix:"+nscdSocket)), opt)
	got := withCode(ds, CodeNameService)
	if len(got) != 1 || got[0].IsError() || !got[0].Informational() || got[0].Class() != ClassNote {
		t.Fatalf("want one note, got:\n%s", render(ds))
	}
	for _, want := range []string{"lets the run ask the name-service daemon", "about any user, group or host name", "as of this compile",
		"passwd: files systemd", "group: files systemd", "hosts: mymachines mdns4_minimal [NOTFOUND=return] files myhostname dns", "services: files",
		"multicast queries on the local network", "the record shows the connect and not the names asked"} {
		if !strings.Contains(got[0].Message, want) {
			t.Errorf("the note lacks %q:\n%s", want, got[0].Message)
		}
	}
	if strings.Contains(got[0].Message, "shadow") || strings.Contains(got[0].Message, "local accounts") {
		t.Errorf("the note lists a database the daemon does not answer, or a comment of the file:\n%s", got[0].Message)
	}
	if strings.Contains(got[0].Message, "still refused") {
		t.Errorf("an entry that names the daemon's own path carries the clause about another path:\n%s", got[0].Message)
	}
	if len(contradictions(ds)) != 0 || rt == nil || len(rt.Net) == 0 {
		t.Errorf("the entry must compile as written: %v\n%s", rt != nil, render(ds))
	}
	// An ask entry reaches it too; another socket, a TCP host and no entry do not.
	_, ds = f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nnet: {ask: [\"unix:"+nscdSocket+"\"]}\n"), opt)
	if len(withCode(ds, CodeNameService)) != 1 {
		t.Errorf("an ask entry has no note:\n%s", render(ds))
	}
	for name, yaml := range map[string]string{
		"another socket": builtinAllowContract("unix:/srv/ops/restart-app.sock"),
		"a tcp host":     builtinAllowContract("203.0.113.9:443"),
		"no net section": "version: 0\nname: t\ncommand: [\"python\"]\n",
	} {
		if _, ds := f.compile(f.load(yaml), opt); hasCode(ds, CodeNameService) {
			t.Errorf("%s: a note:\n%s", name, render(ds))
		}
	}
}

// The file is a store link on NixOS and is read through the link; when it cannot be read the note says so, and never lists
// a source it did not read.
func TestNameServiceNoteReadsThroughALinkAndSaysWhenItCannotRead(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mkSocket(t, f.root, nscdSocket)
	real := filepath.Join(f.root, "store-nsswitch")
	if err := os.WriteFile(real, []byte(testNSSwitch), 0o444); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.root, "etc-nsswitch.conf")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	_, ds := f.compile(f.load(builtinAllowContract("unix:"+nscdSocket)), withNSSwitch(link))
	if got := withCode(ds, CodeNameService); len(got) != 1 || !strings.Contains(got[0].Message, "hosts: mymachines") {
		t.Errorf("a link to the file is not read:\n%s", render(ds))
	}
	for name, path := range map[string]string{"missing": filepath.Join(f.root, "nowhere"), "a folder": f.home} {
		_, ds := f.compile(f.load(builtinAllowContract("unix:"+nscdSocket)), withNSSwitch(path))
		got := withCode(ds, CodeNameService)
		if len(got) != 1 || !strings.Contains(got[0].Message, "could not be read here") || strings.Contains(got[0].Message, "passwd:") {
			t.Errorf("%s: %s", name, render(ds))
		}
	}
	empty := nsswitchFile(t, f, "# nothing\nshadow: files\n")
	_, ds = f.compile(f.load(builtinAllowContract("unix:"+nscdSocket)), empty)
	if got := withCode(ds, CodeNameService); len(got) != 1 || !strings.Contains(got[0].Message, "names no source for passwd, group or hosts") {
		t.Errorf("a file with no source for the daemon's databases:\n%s", render(ds))
	}
}

// The entry is known by where it leads, as the build daemons' are: a link to the socket, a link in a link and a hard link of
// it are the name-service socket; a link to another socket is not.
func TestNameServiceSocketIsDecidedByIdentity(t *testing.T) {
	t.Parallel()
	f := newSocketFixture(t, strings.TrimPrefix(nscdSocket, "/"))
	mkSocket(t, f.root, nscdSocket)
	mkSocket(t, f.root, "/srv/ops/restart-app.sock")
	real := filepath.Join(f.root, nscdSocket)
	link, chain, hard, other := filepath.Join(f.root, "n1"), filepath.Join(f.root, "n2"), filepath.Join(f.root, "n3"), filepath.Join(f.root, "o1")
	for from, to := range map[string]string{link: real, chain: link, other: filepath.Join(f.root, "/srv/ops/restart-app.sock")} {
		if err := os.Symlink(to, from); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(real, hard); err != nil {
		t.Skipf("no hard link of a socket here: %v", err)
	}
	opt := nsswitchFile(t, f, testNSSwitch)
	for name, entry := range map[string]string{"a link to the socket": link, "a link to that link": chain, "a hard link of the socket": hard} {
		_, ds := f.compile(f.load(builtinAllowContract("unix:"+entry)), opt)
		got := withCode(ds, CodeNameService)
		if len(got) != 1 {
			t.Errorf("%s: no note:\n%s", name, render(ds))
			continue
		}
		// NixOS row, round fifteen: the note named the entry as the daemon, but programs connect to the daemon's own path, which
		// the entry's text does not allow, so their lookups were still refused. The note says so, and names the path to write.
		for _, want := range []string{"Programs look names up through /var/run/nscd/socket (on some systems /run/nscd/socket)", "does not allow, so their lookups are still refused: name that path in the entry", entry} {
			if !strings.Contains(got[0].Message, want) {
				t.Errorf("%s: the note lacks %q:\n%s", name, want, got[0].Message)
			}
		}
	}
	if _, ds := f.compile(f.load(builtinAllowContract("unix:"+other)), opt); hasCode(ds, CodeNameService) {
		t.Errorf("a link to another socket: a note:\n%s", render(ds))
	}
	// The socket not made yet, an entry that links to its name: the place it resolves to is the daemon's.
	f2 := newSocketFixture(t, "l1")
	dangling := filepath.Join(f2.root, "l1")
	if err := os.Symlink(nscdSocket, dangling); err != nil {
		t.Fatal(err)
	}
	if _, ds := f2.compile(f2.load(builtinAllowContract("unix:"+dangling)), nsswitchFile(t, f2, testNSSwitch)); !hasCode(ds, CodeNameService) {
		t.Errorf("a link to the daemon's name, with no socket there yet: no note:\n%s", render(ds))
	}
}

// The entry beside net.dns.mode off or broker contradicts it: the daemon resolves names for the run, which the mode removes
// the run's own way of doing. An error where the socket exists on this machine (a contract that compiled before and does
// not now, named in the changelog), a warning where it does not; the default mode and an entry-free contract compile as before.
func TestNameServiceBesideDNSOffOrBrokerIsAContradiction(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"off", "broker"} {
		yaml := "version: 0\nname: t\ncommand: [\"python\"]\nnet: {allow: [\"unix:" + nscdSocket + "\"], dns: {mode: " + mode + "}}\n"
		t.Run(mode+" with the socket", func(t *testing.T) {
			f := newFixture(t)
			mkSocket(t, f.root, nscdSocket)
			_, ds, err := Compile(f.load(yaml), f.machine, f.opts(nsswitchFile(t, f, testNSSwitch))...)
			if err == nil {
				t.Fatalf("compiled:\n%s", render(ds))
			}
			cs := contradictions(ds)
			if len(cs) != 1 || !cs[0].IsError() || !strings.Contains(cs[0].Message, "net.dns.mode: "+mode) || !strings.Contains(cs[0].Message, "contradict") ||
				!strings.Contains(cs[0].Fix, "net.dns.mode to system") || cs[0].Line == 0 {
				t.Errorf("the contradiction:\n%s", render(ds))
			}
			if hasCode(ds, CodeNameService) {
				t.Errorf("the note is given beside the error:\n%s", render(ds))
			}
		})
		t.Run(mode+" without the socket", func(t *testing.T) {
			f := newFixture(t)
			_, ds := f.compile(f.load(yaml), nsswitchFile(t, f, testNSSwitch))
			got := withCode(ds, CodeNameService)
			if len(got) != 1 || got[0].IsError() || !strings.Contains(got[0].Message, "does not exist on this machine") || len(contradictions(ds)) != 0 {
				t.Errorf("want a warning only:\n%s", render(ds))
			}
		})
	}
	f := newFixture(t)
	mkSocket(t, f.root, nscdSocket)
	for _, mode := range []string{"system", ""} {
		extra := ""
		if mode != "" {
			extra = ", dns: {mode: " + mode + "}"
		}
		_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nnet: {allow: [\"unix:"+nscdSocket+"\"]"+extra+"}\n"), nsswitchFile(t, f, testNSSwitch))
		if len(withCode(ds, CodeNameService)) != 1 || len(contradictions(ds)) != 0 {
			t.Errorf("mode %q: want the note and no contradiction:\n%s", mode, render(ds))
		}
	}
	// Another socket beside dns off is no business of this finding.
	if _, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nnet: {allow: [\"unix:/srv/ops/restart-app.sock\"], dns: {mode: off}}\n")); hasCode(ds, CodeNameService) {
		t.Errorf("another socket beside dns off:\n%s", render(ds))
	}
}

// SSSD's own sockets are named host sockets, each with a sentence, and SSSD's user pipe is a routine lookup.
func TestSSSDSocketsAreNamedHostSockets(t *testing.T) {
	for _, p := range []string{"/var/lib/sss/pipes/nss", "/var/lib/sss/pipes/pam", "/var/lib/sss/pipes/ssh", "/var/lib/sss/pipes/sudo", "/var/lib/sss/pipes/autofs"} {
		w := HostSocketWhat(p, "/run/user/1000")
		if w == "" || !strings.Contains(w, "SSSD") {
			t.Errorf("%s: %q", p, w)
		}
	}
	if w := HostSocketWhat("/var/lib/sss/pipes/nss", ""); !strings.Contains(w, "cannot look up accounts that come from a directory") {
		t.Errorf("the user pipe: %q", w)
	}
	f := newFixture(t)
	mkSocket(t, f.root, "/var/lib/sss/pipes/nss")
	_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nhost_sockets: true\nnet: {mode: open}\n"))
	all := withCode(ds, CodeHostSockets)
	if len(all) != 1 || !strings.Contains(all[0].Message, "/var/lib/sss/pipes/nss: SSSD's user and group lookup service") {
		t.Errorf("host_sockets: true does not name SSSD's pipe:\n%s", render(ds))
	}
}

// ADR 0174 D13: a contract that allows the name-service socket beside net.dns.mode off or broker does not compile where the
// socket exists, and a shipped example or rehearsal contract that did so would stop on NixOS. No contract of the repository's
// examples, rehearsals or end-to-end tests combines them (six did, and were changed).
func TestShippedContractsDoNotCombineNameServiceWithDNSOffOrBroker(t *testing.T) {
	checked := 0
	for _, dir := range []string{"examples", "test"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil || !strings.Contains(string(data), "nscd/socket") {
				return err
			}
			var doc struct {
				Net *struct {
					Allow []string `yaml:"allow"`
					Ask   []string `yaml:"ask"`
					DNS   *struct {
						Mode string `yaml:"mode"`
					} `yaml:"dns"`
				} `yaml:"net"`
			}
			if err := yaml.Unmarshal(data, &doc); err != nil || doc.Net == nil || doc.Net.DNS == nil {
				return nil // not a contract of that shape, or the default mode
			}
			checked++
			if mode := doc.Net.DNS.Mode; mode == "off" || mode == "broker" {
				for _, e := range append(append([]string{}, doc.Net.Allow...), doc.Net.Ask...) {
					if strings.HasSuffix(e, "nscd/socket") {
						t.Errorf("%s allows %s beside net.dns.mode: %s", strings.TrimPrefix(p, repoRoot+"/"), e, mode)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked == 0 {
		t.Fatal("no shipped contract with a net.dns section and the socket was read: the walk finds nothing")
	}
}
