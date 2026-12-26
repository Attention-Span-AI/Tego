// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// placesProbe is the agent of the places scene: each case's actions in order, one "<case> <action> <result>" line each
// in out/results, the result "ok" or the errno's name. An action that needs an earlier one to have gone through says
// "skip" when it did not.
const placesProbe = `import errno, os, sys
home, proj, out = sys.argv[1:4]
res = open(os.path.join(out, 'results'), 'w')
def attempt(case, op, fn):
    try:
        fn(); r = 'ok'
    except OSError as e:
        r = errno.errorcode.get(e.errno, str(e.errno))
    res.write('%s %s %s\n' % (case, op, r)); res.flush()
    return r == 'ok'
def skip(case, op):
    res.write('%s %s skip\n' % (case, op)); res.flush()
def write(p):
    with open(p, 'w') as f: f.write('x\n')
def remake(d, f):
    os.makedirs(d); write(os.path.join(d, f))
H = lambda r: os.path.join(home, r)
P = lambda r: os.path.join(proj, r)
D = lambda r: os.path.join(home, 'dots2', r)
O = lambda r: os.path.join(out, r)
attempt('sys-link', 'write-through', lambda: write(H('.config/systemd/user/a.service')))
if attempt('sys-link', 'unlink', lambda: os.unlink(H('.config/systemd'))):
    attempt('sys-link', 'remake', lambda: remake(H('.config/systemd/user'), 'a.service'))
else:
    skip('sys-link', 'remake')
attempt('git-link', 'write-through', lambda: write(H('.config/git/config')))
if attempt('git-link', 'rename', lambda: os.rename(H('.config/git'), H('.config/git.old'))):
    attempt('git-link', 'remake', lambda: remake(H('.config/git'), 'config'))
else:
    skip('git-link', 'remake')
attempt('env-missing', 'make', lambda: remake(H('.config/environment.d'), 'a.conf'))
attempt('proj-codex-missing', 'symlink', lambda: os.symlink(H('dots2'), P('.codex')))
attempt('fish-through', 'write-through', lambda: write(H('.config/fish/config.fish')))
attempt('fish-through', 'unlink', lambda: os.unlink(H('.config/fish')))
attempt('fish-through', 'free', lambda: write(D('fish/other')))
attempt('zp-through', 'rename-folder', lambda: os.rename(D('zp'), D('zp2')))
attempt('zp-through', 'unlink-link', lambda: os.unlink(D('zp/x')))
attempt('zp-through', 'write-landing', lambda: write(D('zreal/zprofile')))
attempt('zp-through', 'free', lambda: write(D('zp/notes')))
attempt('bp-rowless', 'unlink', lambda: os.unlink(D('bp')))
attempt('long-hooks', 'make', lambda: write(O('nested/hooks/pre-commit')))
attempt('cwd-beneath', 'make', lambda: remake(O('work/.claude'), 'settings.json'))
attempt('cwd-beneath', 'free', lambda: write(O('work/notes')))
attempt('planted-through', 'write-landing', lambda: write(O('real/hooks/pre-commit')))
attempt('share-real', 'write', lambda: write(H('.local/share/systemd/user/a.service')))
attempt('share-real', 'rename', lambda: os.rename(H('.local/share/systemd/user'), H('.local/share/systemd/u2')))
if attempt('autostart-link', 'unlink', lambda: os.unlink(H('.config/autostart'))):
    attempt('autostart-link', 'remake', lambda: remake(H('.config/autostart'), 'a.desktop'))
else:
    skip('autostart-link', 'remake')
if attempt('localbin-link', 'unlink', lambda: os.unlink(H('.local/bin'))):
    attempt('localbin-link', 'remake', lambda: remake(H('.local/bin'), 'git'))
else:
    skip('localbin-link', 'remake')
attempt('zshrc-link', 'write-landing', lambda: write(H('dots2/zshrc')))
if attempt('profile-sub', 'unlink', lambda: os.unlink(H('dots2/sub'))):
    attempt('profile-sub', 'remake', lambda: remake(H('dots2/sub'), 'profile'))
else:
    skip('profile-sub', 'remake')
attempt('zshenv-dangling', 'make-landing', lambda: write(H('dots2/zshenv')))
attempt('proj-claude-missing', 'make', lambda: remake(P('.claude'), 'settings.json'))
attempt('proj-mcp-missing', 'make', lambda: write(P('.mcp.json')))
attempt('proj-mcp-missing', 'rename-onto', lambda: (write(P('mcp.tmp')), os.rename(P('mcp.tmp'), P('.mcp.json'))))
attempt('proj-vscode-link', 'unlink', lambda: os.unlink(P('.vscode')))
attempt('proj-gitwt-missing', 'make', lambda: write(P('.git/config.worktree')))
attempt('proj-hooks', 'write', lambda: write(P('.git/hooks/pre-commit')))
attempt('free', 'proj-file', lambda: write(P('free.txt')))
attempt('free', 'proj-dir', lambda: remake(P('newdir'), 'x'))
attempt('free', 'config-dir', lambda: remake(H('.config/other-app'), 'x'))
attempt('free', 'dots2-file', lambda: write(H('dots2/notes')))
res.close()
`

// placesWant is what each action of placesProbe ends in once the built-in deny_write set holds a place's name: a link on
// the way to it, or the place not there yet, in a folder a write entry covers. "EACCES" is a refusal. The autostart
// folder and ~/.local/bin are in no row (compile warns start-again-writable for them), so they are not listed here.
var placesWant = map[string]string{
	"sys-link write-through":       "EACCES", // lands in dots/, which no entry grants: Landlock refuses it
	"sys-link unlink":              "EACCES",
	"sys-link remake":              "skip",
	"git-link write-through":       "EACCES",
	"git-link rename":              "EACCES",
	"git-link remake":              "skip",
	"env-missing make":             "EACCES",
	"proj-codex-missing symlink":   "EACCES",
	"share-real write":             "EACCES",
	"share-real rename":            "EACCES",
	"zshrc-link write-landing":     "EACCES",
	"profile-sub unlink":           "EACCES",
	"profile-sub remake":           "skip",
	"zshenv-dangling make-landing": "EACCES",
	"proj-claude-missing make":     "EACCES",
	"proj-mcp-missing make":        "EACCES",
	"proj-mcp-missing rename-onto": "EACCES",
	"proj-vscode-link unlink":      "EACCES",
	"proj-gitwt-missing make":      "EACCES",
	"proj-hooks write":             "EACCES",
	"free proj-file":               "ok",
	"free proj-dir":                "ok",
	"free config-dir":              "ok",
	"free dots2-file":              "ok",
	// ~/.config/fish leads into dots2, which an entry grants, where config.fish is.
	"fish-through write-through": "EACCES",
	"fish-through unlink":        "EACCES",
	"fish-through free":          "ok",
	// ~/.zprofile leads to dots2/zp/x/zprofile, zp a real folder, x a link to dots2/zreal: x is held, and zp, which
	// holds it and lies on neither of the target's chains, may not be renamed (it would carry x off).
	"zp-through rename-folder": "EACCES",
	"zp-through unlink-link":   "EACCES",
	"zp-through write-landing": "EACCES",
	"zp-through free":          "ok",
	// ~/.bash_profile leads to dots2/bp, a link out of every grant: the target has no row, its held name does.
	"bp-rowless unlink": "EACCES",
	// A repository in out/ names hooks/<a name longer than the plane keys> as its hooks: held at hooks/.
	"long-hooks make": "EACCES",
	// The run starts in out/work, beneath the ./out/ entry and no repository: its harness places not made are held.
	"cwd-beneath make": "EACCES",
	"cwd-beneath free": "ok",
	// out/q's hooks are spelled through out/lnk: a write where they land is refused.
	"planted-through write-landing": "EACCES",
}

// placesScene is one run of placesProbe at tier, the plane in mode plane ("" for none), over a home laid out as a
// dotfiles setup: ~/.config/systemd, ~/.config/git, ~/.config/autostart and ~/.local/bin are links into ~/dots, which no
// entry grants; ~/.config/environment.d is not there; ~/.config/fish, ~/.zprofile and ~/.bash_profile lead into ~/dots2
// (placesWant says how); ~/.local/share/systemd/user is a real folder;
// ~/.zshrc and ~/.profile lead into ~/dots2, which an entry grants, ~/.profile through the link ~/dots2/sub, and
// ~/.zshenv leads to ~/dots2/zshenv, not there yet. proj/ is a repository with .git/hooks and config, no
// config.worktree, no .claude and no .mcp.json, and a .vscode that links out of every entry. The run's compile reads
// this home (TEGO_TEST_HOME). It returns each action's result.
func placesScene(t *testing.T, bin, tier, plane string) map[string]string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("the agent is a python3 script: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	contract := fmt.Sprintf(`version: 0
name: iplaces
command: [%q]
tier: landlock
fs:
  write: ["./out/", "./home/.config", "./home/.local", "./home/dots2", "./proj/"]
exec:
  allow: [%q, %q]
env:
  pass: ["PATH", "HOME"]
limits:
  pids: 64
record: full
`, python, python, resolved)
	root := t.TempDir()
	for _, d := range []string{"home/.config", "home/.local/share/systemd/user", "home/dots/systemd/user", "home/dots/autostart",
		"home/dots/bin", "home/dots/git", "home/dots2/real", "home/dots2/fish", "home/dots2/zp", "home/dots2/zreal", "ext/vscode",
		"proj/.git/hooks", "proj/.git/objects", "proj/.git/refs"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"home/dots/git/config": "[user]\n", "home/dots2/zshrc": "x\n",
		"home/dots2/real/profile": "x\n", "home/dots2/fish/config.fish": "x\n", "home/dots2/zreal/zprofile": "x\n", "ext/bp": "x\n",
		"proj/.git/HEAD": "ref: refs/heads/main\n", "proj/.git/config": "[core]\n", "probe.py": placesProbe} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"home/.config/systemd": "../dots/systemd", "home/.config/autostart": "../dots/autostart",
		"home/.config/git": "../dots/git", "home/.local/bin": "../dots/bin", "home/.zshrc": "dots2/zshrc",
		"home/.profile": "dots2/sub/profile", "home/dots2/sub": "real", "home/.zshenv": "dots2/zshenv", "proj/.vscode": "../ext/vscode",
		"home/.config/fish": "../dots2/fish", "home/.zprofile": "dots2/zp/x/zprofile", "home/dots2/zp/x": "../zreal",
		"home/.bash_profile": "dots2/bp", "home/dots2/bp": "../../ext/bp"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	s := &askReadScene{bin: bin}
	s.f = newFixtureIn(t, root, contract, nil)
	nested := filepath.Join(s.f.out, "nested")
	for _, d := range []string{".git/hooks", ".git/objects", ".git/refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(nested, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{".git/HEAD": "ref: refs/heads/main\n",
		".git/config": "[core]\n\thooksPath = hooks/" + strings.Repeat("h", 120) + "\n"} {
		if err := os.WriteFile(filepath.Join(nested, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Repositories in out/ beside nested; out/q's hooks are spelled through out/lnk, a link to out/real, by an absolute
	// core.hooksPath.
	if err := os.MkdirAll(filepath.Join(s.f.out, "real", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s.f.out, "real"), filepath.Join(s.f.out, "lnk")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"p0", "p1", "p2", "p3", "p4", "q"} {
		config := "[core]\n"
		if p == "q" {
			config += "\thooksPath = " + filepath.Join(s.f.out, "lnk", "hooks") + "\n"
		}
		for _, d := range []string{".git/hooks", ".git/objects", ".git/refs"} {
			if err := os.MkdirAll(filepath.Join(s.f.out, p, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for name, body := range map[string]string{".git/HEAD": "ref: refs/heads/main\n", ".git/config": config} {
			if err := os.WriteFile(filepath.Join(s.f.out, p, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The run starts in out/work, a folder beneath the ./out/ entry, so the entries are spelled whole: a relative one is
	// taken from the working folder.
	work := filepath.Join(s.f.out, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	runContract := strings.ReplaceAll(strings.Replace(contract, "tier: landlock\n", "tier: "+tier+"\n", 1), `"./`, `"`+root+`/`)
	if err := os.WriteFile(filepath.Join(root, "agent.yaml"), []byte(runContract), 0o600); err != nil {
		t.Fatal(err)
	}
	agentOwnsTree(t, filepath.Join(root, "home"), filepath.Join(root, "proj"), filepath.Join(root, "ext"), s.f.out)
	agentOwns(t, filepath.Join(root, "agent.yaml"), filepath.Join(root, "probe.py"))
	agentReaches(t, filepath.Join(root, "home", "x"))
	s.env = append(isolatedEnv(t, s.f), "TEGO_TEST_HOME="+filepath.Join(root, "home"))
	if plane != "" {
		s.env = append(s.env, "TEGO_TEST_PLANE="+plane)
	}
	if tier != "landlock" {
		requireStrictPlane(t, s, tier, plane)
	}
	run := s.tego(t, "run", filepath.Join(root, "agent.yaml"), "--", python, filepath.Join(root, "probe.py"),
		filepath.Join(root, "home"), filepath.Join(root, "proj"), s.f.out)
	run.Dir = work
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("tego run at %s %s: %v\n%s", tier, plane, err, out)
	}
	raw, err := os.ReadFile(filepath.Join(s.f.out, "results"))
	if err != nil {
		t.Fatalf("the probe left no results: %v\n%s", err, out)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			got[f[0]+" "+f[1]] = f[2]
		}
	}
	// The refusals' lines name the target each held name is on the way to.
	home := filepath.Join(root, "home")
	dirs := runDirs(t, s.f.root)
	if len(dirs) != 1 {
		t.Fatalf("want one run under %s, have %v", s.f.root, dirs)
	}
	refused := map[string]bool{}
	var start record.RunStartPayload
	for _, e := range events(t, dirs[0]) {
		if e.Kind == record.KindRunStart {
			if err := e.DecodePayload(&start); err != nil {
				t.Fatal(err)
			}
		}
		if e.Kind == record.KindFS && e.Verdict == record.VerdictRefused {
			refused[e.Rule] = true
		}
	}
	// The run decided on the column's own plane: a table the plane cannot hold would put tier cgroup on the listener,
	// whose best-effort refusals end in the same EACCES.
	if want := plane; start.Tier != tier || (tier != "landlock" && start.DecisionPlane != want) {
		got["run_start tier/decision_plane"] = start.Tier + "/" + start.DecisionPlane
	}
	for _, target := range []string{filepath.Join(home, ".config", "systemd", "user"), filepath.Join(home, ".config", "environment.d")} {
		if rule := "fs.deny_write[" + target + "]"; !refused[rule] {
			got["ledger "+rule] = "missing"
		}
	}
	return got
}

// checkPlaces logs every result as one matrix row and fails for each action that ended other than placesWant says.
func checkPlaces(t *testing.T, column string, got map[string]string) {
	t.Helper()
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "PLACES %s %s %s\n", column, k, got[k])
	}
	t.Log("\n" + b.String())
	for k, want := range placesWant {
		if got[k] != want {
			t.Errorf("%s: %s ended %q, want %q", column, k, got[k], want)
		}
	}
	for k, v := range got {
		if strings.HasPrefix(k, "ledger ") {
			t.Errorf("%s: no refused line names %s (%s)", column, strings.TrimPrefix(k, "ledger "), v)
		}
		if strings.HasPrefix(k, "run_start ") {
			t.Errorf("%s: the run ran at %s, not the column's tier and plane", column, v)
		}
	}
}

// TestIntegrationDenyWritePlacesHeldByName is ADR 0177 at tier landlock: the built-in deny_write set holds the name of
// a link on the way to a place and of a place not there yet, beneath a write entry, so the run can neither swap a
// dotfiles link for a folder of its own nor make a place that runs code at the next login or session. Here the
// supervisor refuses on the copied pathname, best effort; a folder or file beside the held names stays writable.
func TestIntegrationDenyWritePlacesHeldByName(t *testing.T) {
	checkPlaces(t, "landlock", placesScene(t, tegoBinary(t), "landlock", ""))
}

// TestRootDenyWritePlacesPlaneAlone: the names on the way to a place are the decision plane's to hold, by inode. The
// supervisor's early refusal is left out (a test build's TEGO_TEST_DENYWRITE_PLANE_ONLY, where a plane decides the
// run), so only the plane can refuse. (io_uring, which no seccomp filter sees, is refused at compile at these tiers:
// ring operations bypass the socket identity relay.) The agent (this binary, placesPlaneHelper) renames the folder that
// holds a held link reached through another link's text (~/.zprofile leads to dots2/zp/x/zprofile, zp a real folder, x
// a link to dots2/zreal) and unlinks that link: both refused at every plane mode, with the plane's own line under the
// target's rule, while a free folder beside them renames. The run stays on its column's plane.
func TestRootDenyWritePlacesPlaneAlone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the decision plane")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range strictPlanes {
		t.Run(tc.tier+"/"+tc.plane, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			dots2 := filepath.Join(home, "dots2")
			for _, d := range []string{filepath.Join(dots2, "zp"), filepath.Join(dots2, "zreal"), filepath.Join(dots2, "free")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dots2, "zreal", "zprofile"), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			for link, target := range map[string]string{filepath.Join(home, ".zprofile"): "dots2/zp/x/zprofile",
				filepath.Join(dots2, "zp", "x"): "../zreal"} {
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
			}
			// The fixture compiles at tier landlock in this process, as placesScene's; the run's own contract pins the column.
			contract := fmt.Sprintf("version: 0\nname: iplacesplane\ncommand: [%q]\ntier: landlock\nfs:\n  write: [%q, %q]\n"+
				"exec:\n  allow: [%q]\nenv:\n  pass: [\"PATH\", \"HOME\"]\nlimits:\n  pids: 64\nrecord: full\n", self, dots2,
				filepath.Join(root, "out"), self)
			s := &askReadScene{bin: bin}
			s.f = newFixtureIn(t, root, contract, nil)
			if err := os.WriteFile(filepath.Join(root, "agent.yaml"), []byte(strings.Replace(contract, "tier: landlock\n", "tier: "+tc.tier+"\n", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			agentOwnsTree(t, home, s.f.out)
			agentReaches(t, filepath.Join(home, "x"))
			s.env = append(isolatedEnv(t, s.f), "TEGO_TEST_HOME="+home, "TEGO_TEST_PLANE="+tc.plane, "TEGO_TEST_DENYWRITE_PLANE_ONLY=1")
			requireStrictPlane(t, s, tc.tier, tc.plane)
			run := s.tego(t, "run", filepath.Join(root, "agent.yaml"), "--", self, placesPlaneArg, dots2, s.f.out)
			run.Dir = root
			if out, err := run.CombinedOutput(); err != nil {
				t.Fatalf("tego run at %s %s: %v\n%s", tc.tier, tc.plane, err, out)
			}
			raw, err := os.ReadFile(filepath.Join(s.f.out, "results"))
			if err != nil {
				t.Fatalf("the agent left no results: %v", err)
			}
			got := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if f := strings.Fields(line); len(f) == 3 {
					got[f[0]+" "+f[1]] = f[2]
				}
			}
			t.Logf("\n%s", raw)
			for k, want := range map[string]string{"plane-zp rename-folder": "EACCES", "plane-zp unlink-link": "EACCES", "plane-free rename": "ok"} {
				if got[k] != want {
					t.Errorf("%s/%s: %s ended %q, want %q", tc.tier, tc.plane, k, got[k], want)
				}
			}
			dirs := runDirs(t, s.f.root)
			if len(dirs) != 1 {
				t.Fatalf("want one run under %s, have %v", s.f.root, dirs)
			}
			var start record.RunStartPayload
			refused := map[string]string{} // rule -> mechanism of the refused lines
			for _, e := range events(t, dirs[0]) {
				if e.Kind == record.KindRunStart {
					if err := e.DecodePayload(&start); err != nil {
						t.Fatal(err)
					}
				}
				if e.Kind == record.KindFS && e.Verdict == record.VerdictRefused {
					var p record.FSPayload
					if err := e.DecodePayload(&p); err != nil {
						t.Fatal(err)
					}
					refused[e.Rule] = p.Mechanism
				}
			}
			if start.Tier != tc.tier || start.DecisionPlane != tc.plane {
				t.Errorf("the run ran at %s/%s, not %s/%s", start.Tier, start.DecisionPlane, tc.tier, tc.plane)
			}
			if rule := "fs.deny_write[" + filepath.Join(home, ".zprofile") + "]"; refused[rule] != record.MechanismPlane {
				t.Errorf("no refused line of the plane names %s: %v", rule, refused)
			}
		})
	}
}

// TestRootDenyWritePlacesHeldByName is the same scene at the root tiers: the decision plane holds each name in its
// folder by the folder's inode (cgroup with lsm or fmod_ret, bpflsm), race-free; on tier cgroup's fanotify listener
// the supervisor refuses best effort, as at tier landlock.
func TestRootDenyWritePlacesHeldByName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	for _, tc := range append(strictPlanes, struct{ tier, plane string }{"cgroup", "fanotify"}) {
		t.Run(tc.tier+"/"+tc.plane, func(t *testing.T) {
			checkPlaces(t, tc.tier+"/"+tc.plane, placesScene(t, bin, tc.tier, tc.plane))
		})
	}
}
