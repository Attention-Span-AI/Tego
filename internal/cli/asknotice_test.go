// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/rootpath"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const testRun = identity.RunID("20261026T101500Z-ab12cd34-0011aa22")

// TestAskAnswerLine (G5): the line a run that can ask prints before its agent's first screen names the run and the
// exact commands that answer, and mentions the desktop notice only when one will be sent.
func TestAskAnswerLine(t *testing.T) {
	old := namedSelf
	namedSelf = func() (string, string) { return "/opt/tego/tego", "" }
	t.Cleanup(func() { namedSelf = old })
	for _, desktop := range []bool{false, true} {
		line, tego := askAnswerLine("tego run", testRun, desktop, desktop), "tego"
		if desktop { // and here through sudo: the run is root's, and only root's tego finds it
			tego = "sudo /opt/tego/tego"
		}
		for _, want := range []string{
			"terminal: " + tego + " ask " + string(testRun),
			"then " + tego + " approve " + string(testRun) + " <ask_id>",
			"(or deny)",
			"Approvals",
		} {
			if !strings.Contains(line, want) {
				t.Errorf("desktop %v: line %q lacks %q", desktop, line, want)
			}
		}
		if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
			t.Errorf("desktop %v: %q is not one line", desktop, line)
		}
		if got := strings.Contains(line, "desktop"); got != desktop {
			t.Errorf("desktop %v: line %q mentions the desktop notice: %v", desktop, line, got)
		}
	}
	// A tego that no root command can name safely: the line gives no command to paste, and why.
	namedSelf = func() (string, string) { return "", "this tego lies in a folder others can write." }
	line := askAnswerLine("tego run", testRun, false, true)
	if strings.Contains(line, "sudo") || !strings.Contains(line, "tego ask "+string(testRun)+" as root") || !strings.Contains(line, "(this tego lies in a folder others can write)") {
		t.Errorf("a tego that cannot be named: %q", line)
	}
}

// TestAskNoticesWanted: the line needs a contract that can ask and cli in ask.notify (the quiet start: a run that
// cannot ask prints nothing new); the desktop notice also needs desktop, tier landlock (the one tier whose launcher
// places no fanotify mark, so it may start a process during the run, ADR 0021 (3)) and a launcher that is not root.
func TestAskNoticesWanted(t *testing.T) {
	asks := &agent.RuleTable{AskConfig: &agent.AskConfig{}}
	cases := []struct {
		name          string
		rt            *agent.RuleTable
		notify        []string
		tier          backend.Tier
		euid          int
		line, desktop bool
	}{
		{"no ask rules", &agent.RuleTable{}, []string{"cli", "desktop"}, backend.TierLandlock, 1000, false, false},
		{"default", asks, config.DefaultAskNotify(), backend.TierLandlock, 1000, true, true},
		{"cli only", asks, []string{"cli"}, backend.TierLandlock, 1000, true, false},
		{"desktop only", asks, []string{"desktop"}, backend.TierLandlock, 1000, false, true},
		{"off", asks, []string{}, backend.TierLandlock, 1000, false, false},
		{"tier cgroup", asks, config.DefaultAskNotify(), backend.TierCgroup, 1000, true, false},
		{"root launcher", asks, config.DefaultAskNotify(), backend.TierLandlock, 0, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line, desktop := askNotices(tc.rt, tc.notify, tc.tier, tc.euid)
			if line != tc.line || desktop != tc.desktop {
				t.Errorf("askNotices = line %v desktop %v, want %v %v", line, desktop, tc.line, tc.desktop)
			}
		})
	}
}

// TestNotifierMustBeRootOwned: the launcher runs the notifier outside the run, so a notify-send the agent could write
// (in a folder of the person's own, which a contract may let the agent write) is never run: only a file whose every
// directory up to / is root's and writable by root alone is.
func TestNotifierMustBeRootOwned(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notify-send"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// As root, a temporary folder of root's own is root's alone, and its file rightly passes.
	if got, err := findNotifier(dir); os.Geteuid() != 0 && (err == nil || got != "") {
		t.Errorf("findNotifier on a PATH of the test's own folder = %q, %v; want none", got, err)
	}
	if _, err := findNotifier("relative/bin:"); err == nil {
		t.Error("a relative PATH entry was searched")
	}
}

// TestNotifierIsCheckedOnEveryLink: a notify-send that is a link in a folder the person can write is no notifier, even
// when the link ends at a root-owned program: the folder and every link on the way are checked, not only the end.
func TestNotifierIsCheckedOnEveryLink(t *testing.T) {
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	if err := os.Symlink(sh, filepath.Join(dir, "notify-send")); err != nil {
		t.Fatal(err)
	}
	if got, err := findNotifier(dir); os.Geteuid() != 0 && (err == nil || got != "") {
		t.Errorf("findNotifier on a PATH folder of the test's own = %q, %v; want none", got, err)
	}
}

// node is one entry of a fixture tree: its owner, its type and permission bits, and a link's target.
type node struct {
	uid  uint32
	mode uint32
	to   string
}

const (
	rootDir    = unix.S_IFDIR | 0o755
	storeDir   = unix.S_IFDIR | 0o555
	rootProg   = unix.S_IFREG | 0o555
	homeDir    = unix.S_IFDIR | 0o700
	anyLink    = unix.S_IFLNK | 0o777
	theStore   = "/nix/store"
	libnotify  = "/nix/store/bbbb-libnotify-0.8.4"
	notifyFile = libnotify + "/bin/notify-send"
)

// notifierTree is a file system laid out in a map, for trees no test could build (root-owned, the store's mode).
func notifierTree(nodes map[string]node) rootpath.FS {
	return rootpath.FS{
		Lstat: func(p string, st *unix.Stat_t) error {
			n, ok := nodes[p]
			if !ok {
				return unix.ENOENT
			}
			st.Uid, st.Mode = n.uid, n.mode
			return nil
		},
		Readlink: func(p string) (string, error) {
			n, ok := nodes[p]
			if !ok || n.mode&unix.S_IFMT != unix.S_IFLNK {
				return "", unix.EINVAL
			}
			return n.to, nil
		},
	}
}

// debianTree is a Debian-like system: /bin a link to usr/bin, notify-send a file in /usr/bin beside a general program
// (bash), a home of uid 1000 with folders a contract may let the agent write, and a multi-user Nix store holding a
// file the user added.
func debianTree() map[string]node {
	return map[string]node{
		"/":                      {0, rootDir, ""},
		"/bin":                   {0, anyLink, "usr/bin"},
		"/usr":                   {0, rootDir, ""},
		"/usr/bin":               {0, rootDir, ""},
		"/usr/bin/notify-send":   {0, rootProg, ""},
		"/usr/bin/bash":          {0, rootProg, ""},
		"/home":                  {0, rootDir, ""},
		"/home/u":                {1000, homeDir, ""},
		"/home/u/.local":         {1000, homeDir, ""},
		"/home/u/.local/bin":     {1000, homeDir, ""},
		"/home/u/.local/state":   {1000, homeDir, ""},
		"/home/u/go":             {1000, homeDir, ""},
		"/home/u/go/bin":         {1000, homeDir, ""},
		"/nix":                   {0, rootDir, ""},
		theStore:                 {0, unix.S_IFDIR | unix.S_ISVTX | 0o775, ""},
		"/nix/store/cccc-mine":   {0, storeDir, ""},
		"/nix/store/cccc-mine/x": {0, rootProg, ""},
	}
}

// nixosTree is a NixOS-like system: notify-send reached through /run/current-system's chain of root links into the
// libnotify package in the store, the per-user profile of the system configuration (/etc/profiles/per-user/u, also
// root's), and ~/.nix-profile, the person's own chain of links.
func nixosTree() map[string]node {
	sys := "/nix/store/aaaa-nixos-system-26.11"
	m := debianTree()
	delete(m, "/usr/bin/notify-send")
	maps.Copy(m, map[string]node{
		"/run":                                 {0, rootDir, ""},
		"/run/current-system":                  {0, anyLink, sys},
		sys:                                    {0, storeDir, ""},
		sys + "/sw":                            {0, storeDir, ""},
		sys + "/sw/bin":                        {0, storeDir, ""},
		sys + "/sw/bin/notify-send":            {0, anyLink, notifyFile},
		libnotify:                              {0, storeDir, ""},
		libnotify + "/bin":                     {0, storeDir, ""},
		notifyFile:                             {0, rootProg, ""},
		"/etc":                                 {0, rootDir, ""},
		"/etc/profiles":                        {0, rootDir, ""},
		"/etc/profiles/per-user":               {0, rootDir, ""},
		"/etc/profiles/per-user/u":             {0, anyLink, "/nix/store/dddd-user-environment"},
		"/nix/store/dddd-user-environment":     {0, storeDir, ""},
		"/nix/store/dddd-user-environment/bin": {0, storeDir, ""},
		"/home/u/.nix-profile":                 {1000, anyLink, "/home/u/.local/state/nix/profiles/profile"},
		"/home/u/.local/state/nix":             {1000, homeDir, ""},
		"/home/u/.local/state/nix/profiles":    {1000, homeDir, ""},
		"/home/u/.local/state/nix/profiles/profile": {1000, anyLink, "/nix/store/cccc-mine"},
	})
	return m
}

// TestNotifierOnRealLayouts: the notifier a Debian-like and a NixOS-like system install is found, as the file the walk
// ended at; a notify-send in a folder the person can write is refused, whether it is a link to a general program or a
// link into the store (which any user the Nix daemon serves can add a file to), and a later root-owned notifier on
// PATH is then used instead. The store is admitted only as the walk admits it.
func TestNotifierOnRealLayouts(t *testing.T) {
	const nixosPath = "/home/u/.local/bin:/home/u/.nix-profile/bin:/etc/profiles/per-user/u/bin:/run/current-system/sw/bin"
	for _, tc := range []struct {
		name   string
		tree   func() map[string]node
		change map[string]node
		path   string
		want   string
	}{
		{"Debian: /usr/bin", debianTree, nil, "/home/u/.local/bin:/usr/local/bin:/usr/bin:/bin", "/usr/bin/notify-send"},
		{"Debian: through the /bin link", debianTree, nil, "/bin", "/usr/bin/notify-send"},
		{"NixOS: the system's chain into the store", nixosTree, nil, nixosPath, notifyFile},
		{"NixOS: the per-user profile of the system configuration", nixosTree, map[string]node{
			"/nix/store/dddd-user-environment/bin/notify-send": {0, anyLink, notifyFile},
		}, "/etc/profiles/per-user/u/bin", notifyFile},
		{"a link to a general program in a writable PATH folder", debianTree, map[string]node{
			"/home/u/.local/bin/notify-send": {1000, anyLink, "/usr/bin/bash"},
		}, "/home/u/.local/bin", ""},
		{"a root-owned link in a writable PATH folder", debianTree, map[string]node{
			"/home/u/.local/bin/notify-send": {0, anyLink, "/usr/bin/bash"},
		}, "/home/u/.local/bin", ""},
		{"a link into the store from a writable PATH folder", debianTree, map[string]node{
			"/home/u/go/bin/notify-send": {1000, anyLink, "/nix/store/cccc-mine/x"},
		}, "/home/u/go/bin", ""},
		{"a profile in the home that links into the store", nixosTree, map[string]node{
			"/nix/store/cccc-mine/bin":             {0, storeDir, ""},
			"/nix/store/cccc-mine/bin/notify-send": {0, rootProg, ""},
		}, "/home/u/.nix-profile/bin", ""},
		{"a writable folder first, the system's notifier later", nixosTree, map[string]node{
			"/home/u/.local/bin/notify-send": {1000, anyLink, "/usr/bin/bash"},
		}, nixosPath, notifyFile},
		{"the store without its sticky bit", nixosTree, map[string]node{
			theStore: {0, unix.S_IFDIR | 0o775, ""},
		}, "/run/current-system/sw/bin", ""},
		{"the store writable by others", nixosTree, map[string]node{
			theStore: {0, unix.S_IFDIR | unix.S_ISVTX | 0o777, ""},
		}, "/run/current-system/sw/bin", ""},
		{"the store owned by a user", nixosTree, map[string]node{
			theStore: {1000, unix.S_IFDIR | unix.S_ISVTX | 0o775, ""},
		}, "/run/current-system/sw/bin", ""},
		{"a group-writable folder inside the store", nixosTree, map[string]node{
			libnotify + "/bin": {0, unix.S_IFDIR | 0o775, ""},
		}, "/run/current-system/sw/bin", ""},
		{"a sticky group-writable /nix", nixosTree, map[string]node{
			"/nix": {0, unix.S_IFDIR | unix.S_ISVTX | 0o775, ""},
		}, "/run/current-system/sw/bin", ""},
		{"a notifier that is not executable", debianTree, map[string]node{
			"/usr/bin/notify-send": {0, unix.S_IFREG | 0o444, ""},
		}, "/usr/bin", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.tree()
			maps.Copy(m, tc.change)
			got, err := findNotifierIn(tc.path, notifierTree(m))
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("findNotifierIn(%q) = %q, %v; want %q", tc.path, got, err, tc.want)
			}
		})
	}
}

// stubNotifier writes a notify-send stand-in that appends its arguments, one per line, to <dir>/argv, then runs
// extra.
func stubNotifier(t *testing.T, extra string) (bin, argv string) {
	t.Helper()
	dir := t.TempDir()
	bin, argv = filepath.Join(dir, "notify-send"), filepath.Join(dir, "argv")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + argv + "; done\necho --- >> " + argv + "\n" + extra
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argv
}

// TestDesktopNoticeRunsTheNotifier: one held request starts the notifier once, with argv only (no shell), after "--"
// so nothing in the text is an option, naming the agent (markup and control bytes made inert) and the command that
// answers; never the target or the rule.
func TestDesktopNoticeRunsTheNotifier(t *testing.T) {
	bin, argv := stubNotifier(t, "")
	n := newDesktopNotice(bin, nil, "evil<b>&\x1b]0;x\x07", nil)
	defer n.stop()
	n.tell(tegoruntime.AskPending{Run: testRun, AskID: "q-0123456789abcdef0123456789abcdef", Op: "open"})
	var got string
	testutil.Eventually(t, func() bool {
		b, err := os.ReadFile(argv)
		got = string(b)
		return err == nil && strings.Contains(got, "---")
	}, "the notifier has written its argument list")
	lines := strings.Split(strings.TrimSuffix(got, "---\n"), "\n")
	if len(lines) < 5 || lines[0] != "-a" || lines[1] != "tego" || lines[2] != "--" {
		t.Fatalf("notifier argv %q", lines)
	}
	body := strings.Join(lines[3:], "\n")
	for _, want := range []string{"tego ask " + string(testRun), "evil&lt;b&gt;&amp;", "open"} {
		if !strings.Contains(body, want) {
			t.Errorf("notice %q lacks %q", body, want)
		}
	}
	if strings.ContainsAny(body, "\x1b\x07<>") {
		t.Errorf("notice %q carries a control byte or raw markup", body)
	}
}

// TestDesktopNoticeNeverHoldsTheRequest: tell returns at once whatever the notifier does, a notifier that hangs is
// killed, and stop returns promptly: the broker calls tell on the goroutine that holds the agent's operation.
func TestDesktopNoticeNeverHoldsTheRequest(t *testing.T) {
	bin, argv := stubNotifier(t, "exec sleep 30\n")
	n := newDesktopNotice(bin, nil, "a", nil)
	start := time.Now()
	for range 100 {
		n.tell(tegoruntime.AskPending{Run: testRun, AskID: "q-0123456789abcdef0123456789abcdef", Op: "connect"})
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("100 tells took %s", d)
	}
	testutil.Eventually(t, func() bool { _, err := os.Stat(argv); return err == nil }, "the notifier has started")
	start = time.Now()
	n.stop()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("stop took %s with a hanging notifier", d)
	}
	b, _ := os.ReadFile(argv)
	if c := strings.Count(string(b), "---"); c > 2 {
		t.Errorf("a burst of 100 asks started the notifier %d times; want the one running and at most one queued", c)
	}
}
