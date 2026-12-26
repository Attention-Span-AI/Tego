// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdUpdate) }

// cmdUpdate is `tego update [--check] [--version TAG]` on Linux: it says which Tego is installed and where, shows the
// installer's own line for this system, asks, and runs that line. The installer does the download and every check (its
// checksums, who published the release, whether the programs run before it replaces anything): tego update adds none of
// them and weakens none, so it is the guide's line and nothing else. With no terminal it prints the line and stops with
// the status of "a person must act" (usage, 2), as `tego uninstall` does.
//
// Which line. A person on a release gets the line for the latest release. A person on a release candidate does NOT:
// until the release that follows a candidate is out, "latest" is an older Tego, and the script that address serves is
// that older release's own installer, which may put it over a newer Tego without asking (v0.1.3's does). So from a
// candidate nothing runs without --version, and the screen says where the versions are listed. A --version that is
// older than the running Tego is asked for with a typed yes by tego itself, for the same reason. Tego looks nothing
// up: it compares only the two names it has.
func cmdUpdate() Command {
	var check bool
	var version string
	return Command{
		Name:    "update",
		Summary: "update Tego to the latest release (runs the installer's own line)",
		Usage:   "[--check] [--version vX.Y.Z]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&check, "check", false, "only report: which Tego is installed, where, and the line that updates it; change nothing")
			fs.StringVar(&version, "version", "", "install this tag instead of the latest release, as TEGO_VERSION does in the install line; needed from a release candidate")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego update: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if why := updateElsewhere(setupHost()); why != "" {
				message(stderr, "", 0, 0, "tego update: "+why, codeUsage)
				return identity.ExitUsage
			}
			if !check {
				if a := selfAnswer(); !a.Outside() {
					message(stderr, "", 0, 0, notOutside("update", a, "cannot replace the program that governs it", "Tego was not updated", "nothing was changed"), codeGoverned)
					return identity.ExitError
				}
			}
			env, err := realUpdateEnv(stdout, stderr)
			if err != nil {
				message(stderr, "", 0, 0, "tego update: "+err.Error(), codeUsage)
				return identity.ExitError
			}
			env.check, env.want = check, version
			return runUpdate(ctx, env)
		},
	}
}

// updateElsewhere is why tego update does not replace the Tego of a Linux that Tego's installer made on a Mac or on Windows:
// the install line there updates that Linux and its own command together. It is "" where this Linux updates itself.
func updateElsewhere(h guideHost) string {
	if h != hostMac && h != hostWindows {
		return ""
	}
	return "this is Tego's Linux inside " + h.returnTo() + "; to update Tego, run the install line again in a terminal on " + h.returnTo()
}

// updateEnv is everything runUpdate touches, so a test runs it with a build, a program and an installer of its own.
type updateEnv struct {
	version string // the running build's version
	self    string // the running tego's path, links resolved
	home    string
	// nix is how the Nix store program at self was installed; NotStore for a program outside the store.
	nix    nixos.Method
	in     io.Reader
	out    io.Writer
	errOut io.Writer
	// interactive says a person can answer; color is whether the output is a terminal.
	interactive bool
	color       bool

	check bool
	want  string // --version

	// environ is the environment tego update was started with (os.Environ form).
	environ []string
	// fetchInstaller downloads the installer script whole, or says why it could not; runInstaller runs a complete script in sh on this
	// terminal with exactly env as its environment and returns its exit status.
	fetchInstaller func(ctx context.Context, url string) ([]byte, error)
	runInstaller   func(ctx context.Context, script []byte, env []string) (int, error)
	// live names the runs still going ("agent (run id)"); an error means it could not tell.
	live func(ctx context.Context) ([]string, error)
	// replaced says whether the program at self is a different file than it was when asked first (the installer replaces
	// it by rename).
	replaced func() bool
}

// releaseVersion matches a version the installer accepts for TEGO_VERSION: v0.2.0 or v0.2.0-rc.4.
var releaseVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

// releasesPage is where a person reads which versions exist.
const releasesPage = "https://github.com/Attention-Span-AI/Tego/releases"

// compareRelease orders two names that matched releaseVersion as Semantic Versioning does: v0.2.0-rc.4 comes before
// v0.2.0-rc.10, which comes before v0.2.0, which comes before v0.2.1. It is negative when a comes first.
func compareRelease(a, b string) int {
	aCore, aPre, _ := strings.Cut(strings.TrimPrefix(a, "v"), "-")
	bCore, bPre, _ := strings.Cut(strings.TrimPrefix(b, "v"), "-")
	as, bs := strings.Split(aCore, "."), strings.Split(bCore, ".")
	for i := 0; i < 3; i++ {
		if c := compareDigits(as[i], bs[i]); c != 0 {
			return c
		}
	}
	switch {
	case aPre == "" && bPre == "":
		return 0
	case aPre == "": // a release comes after its own candidates
		return 1 // an ordering, not an exit code (I9)
	case bPre == "":
		return -1 // an ordering, not an exit code (I9)
	}
	ai, bi := strings.Split(aPre, "."), strings.Split(bPre, ".")
	for i := 0; i < len(ai) && i < len(bi); i++ {
		aNum, bNum := allDigits(ai[i]), allDigits(bi[i])
		c := 0
		switch {
		case aNum && bNum:
			c = compareDigits(ai[i], bi[i])
		case aNum: // a number comes before a word
			c = -1
		case bNum:
			c = 1
		default:
			c = strings.Compare(ai[i], bi[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(ai), len(bi))
}

// compareDigits compares two strings of digits as numbers of any length.
func compareDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// updateLine is the install line for this person: the guide's line for the latest release, or, for a named tag, the guide's
// line for that tag (the release candidates' form), with the folder when it is not the installer's default.
func updateLine(tag, dir, defaultDir string) string {
	prefix := ""
	if dir != defaultDir {
		prefix = "TEGO_PREFIX=" + shellWord(dir) + " "
	}
	if tag == "" {
		return strings.TrimSuffix(installLine, "| sh") + "| " + prefix + "sh"
	}
	return "curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/download/" + tag + "/install.sh | " + prefix + "TEGO_VERSION=" + tag + " sh"
}

// runUpdate is the in-process body of update.
func runUpdate(ctx context.Context, e *updateEnv) int {
	g := newWalk(e.in, e.out, e.color)
	g.col = colTop
	g.dcol = colTop + "  " // this screen has no step column: two levels, two and four spaces in
	answers := newLineAnswers(e.in)
	if e.want != "" && !releaseVersion.MatchString(e.want) {
		g.bad("--version " + e.want + " is not a release name: write it like v0.2.0, or v0.2.0-rc.5 for a release candidate")
		return identity.ExitUsage
	}
	if e.nix != nixos.NotStore {
		// A program in the Nix store is updated by the configuration that put it there: the installer's line would write a
		// second copy into ~/.local/bin beside it, and the store file cannot be replaced.
		g.bad("This tego (" + orUnknown(e.version) + ") is installed by Nix, so tego update does not apply to it.")
		g.detail(e.nix.UpdateHow())
		for _, l := range e.nix.UpdateLines() {
			g.cmd(l)
		}
		g.top("Nothing was changed.")
		return identity.ExitUsage
	}
	tag := e.version
	if !releaseVersion.MatchString(tag) {
		g.bad("This tego (" + orUnknown(e.version) + ") was not installed from a release, so tego update does not apply to it.")
		g.detail("It was built from source: build it again from your checkout. The install line, " + installLine + ", installs a release beside it.")
		return identity.ExitUsage
	}
	dir := filepath.Dir(e.self)
	defaultDir := filepath.Join(e.home, ".local", "bin")
	candidate := strings.Contains(tag, "-")
	older := e.want != "" && compareRelease(e.want, tag) < 0
	line := updateLine(e.want, dir, defaultDir)
	installerEnv, settings, ignored := installerEnvironment(e.environ, dir, e.want)

	g.line("")
	g.line("%s%sTego %s is installed in %s.%s", colTop, g.bold, tag, e.tilde(dir), g.offEsc)
	if candidate && e.want == "" {
		// Never the latest-release line from a candidate: see cmdUpdate.
		release, _, _ := strings.Cut(tag, "-")
		g.detail("This is a release candidate. From a candidate, tego update does not choose the next version itself: the latest release")
		g.detail("can be older than the Tego you have. The versions are listed at " + releasesPage)
		g.top("To move to one of them, name it:")
		g.cmd("tego update --version vX.Y.Z")
		g.detail("For example a newer candidate, or " + release + " once it is released.")
		if e.check {
			return identity.ExitOK
		}
		g.top("Nothing was changed.")
		return identity.ExitUsage
	}
	// An exported TEGO_VERSION would make the installer install that version with no question (it asks only when the version
	// came from "latest"), so the typed yes for an older version could be skipped by a variable left in a shell.
	if v := envValue(e.environ, "TEGO_VERSION"); v != "" && e.want == "" {
		g.bad("TEGO_VERSION is set in your environment to " + record.Printable(v) + ": use tego update --version " + record.Printable(v) + ", or unset it.")
		return identity.ExitUsage
	}
	switch {
	case older:
		g.todo(e.want + " is OLDER than the Tego you have. Its installer may put it over yours without asking.")
	case e.want != "":
		g.top("Update: install " + e.want + ".")
	}
	g.top("To update, Tego runs the installer's own line:")
	g.cmd(line)
	g.detail("The installer does every check (checksums, who published the release, a trial run of the new program); tego update adds none.")
	g.detail("Tego downloads the script first and runs it only when all of it arrived; a failed download changes nothing and says so.")
	if len(settings) > 0 {
		g.top("The installer will also use these settings from your environment:")
		for _, kv := range settings {
			g.detail(record.Printable(kv))
		}
	}
	if ignored != "" {
		g.detail("TEGO_PREFIX is set to " + record.Printable(ignored) + " in your environment; tego update ignores it and updates the folder it runs from, " + e.tilde(dir) + ".")
	}
	if dir != defaultDir {
		g.detail("This tego is not in the installer's default folder, so the line names its folder. If you cannot write there, run it as the owner of " + e.tilde(dir) + ".")
	}
	if e.check {
		return identity.ExitOK
	}
	if !e.interactive {
		g.line("")
		g.bad("tego update asks before it runs the installer, so it runs in a terminal. Run the line above yourself.")
		return identity.ExitUsage
	}
	g.line("")
	if older {
		// An older release's installer may not ask, so tego does, and Enter is not a yes.
		answers.dropTyped()
		fmt.Fprintf(e.out, "%sInstall the older %s over %s? Type yes to do it: ", colTop, e.want, tag)
		answer, _ := answers.line()
		if strings.TrimSpace(answer) != "yes" {
			g.top("Nothing was changed.")
			return identity.ExitOK
		}
	} else {
		ok, err := askYesNo(answers, e.out, "Run it now?", true)
		if err != nil || !ok {
			g.top("Nothing was changed.")
			return identity.ExitOK
		}
	}
	g.line("")
	script, err := e.fetchInstaller(ctx, installerURL(e.want))
	if err == nil && len(script) == 0 {
		err = errors.New("nothing came back")
	}
	if err != nil {
		g.bad("Not updated: the download failed (" + oneLine(record.Printable(err.Error())) + "). Nothing was changed.")
		return identity.ExitError
	}
	rc, err := e.runInstaller(ctx, script, installerEnv)
	g.line("")
	if err != nil {
		g.bad("Could not run the installer: " + err.Error())
		return identity.ExitError
	}
	if rc != 0 {
		g.bad(fmt.Sprintf("The installer stopped with status %d, so nothing more was done here. Its own words above say why.", rc))
		return identity.ExitError
	}
	if e.replaced != nil && !e.replaced() {
		g.ok("The installer found nothing to change here: Tego is as the release has it.")
		return identity.ExitOK
	}
	g.ok("Tego was updated. Your records, contracts and saved sign-ins were not touched.")
	runs, err := e.live(ctx)
	switch {
	case err != nil:
		g.detail("Could not tell which runs are still going (" + oneLine(err.Error()) + "). Runs that started before the update keep the build they started with until you restart them.")
	case len(runs) > 0:
		g.todo(fmt.Sprintf("%d run%s started before the update and %s still going on the old build. Nothing interrupted %s; each keeps the old build until it is restarted:",
			len(runs), plural(len(runs)), isAre(len(runs)), pronoun(len(runs))))
		for _, r := range runs {
			g.detail("- " + r)
		}
		g.detail("Stop and start them again (tego stop <run>, then tego run ...) to use the new build; they were not interrupted.")
	}
	return identity.ExitOK
}

func (e *updateEnv) tilde(p string) string { return tildeHome(p, e.home) }

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// realUpdateEnv is the environment of the real command: this process's own program, home and terminal.
func realUpdateEnv(stdout, stderr io.Writer) (*updateEnv, error) {
	euid := os.Geteuid()
	if euid == 0 {
		return nil, errNoRootUpdate
	}
	home, ok := invokingHome(euid)
	if !ok {
		return nil, errUpdateNoHome
	}
	self, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	before, _ := os.Stat(self)
	tty := guideInteractive(stdout)
	tools := &installerTools{environ: os.Environ()}
	return &updateEnv{
		version: buildInfo(debug.ReadBuildInfo).Tego, self: self, home: home, nix: nixos.HowInstalled(self, home),
		in: os.Stdin, out: stdout, errOut: stderr, interactive: tty, color: tty,
		environ:        os.Environ(),
		fetchInstaller: tools.fetchInstaller, runInstaller: tools.runInstaller,
		live: realRunningRuns,
		replaced: func() bool {
			after, err := os.Stat(self)
			return err == nil && before != nil && !os.SameFile(before, after)
		},
	}, nil
}

var (
	errNoRootUpdate = errors.New("tego update changes one account's Tego: run it as that user, without sudo")
	errUpdateNoHome = errors.New("your home folder is not known")
)

// installerURL is the address the guide's line downloads the installer from: the latest release's, or the named tag's.
func installerURL(tag string) string {
	if tag == "" {
		return strings.TrimSuffix(strings.TrimPrefix(installLine, "curl -fsSL "), " | sh")
	}
	return "https://github.com/Attention-Span-AI/Tego/releases/download/" + tag + "/install.sh"
}

// installerShown are the installer settings tego update passes on when it finds them in the environment, and shows before it
// asks: a person behind a mirror needs them, and each one changes where the installer downloads from or how much it checks.
// installerQuiet are passed on without being shown (a time limit and verbose output change neither). Every other TEGO_
// variable is dropped, the tests' TEGO_TEST_* ones included, and TEGO_PREFIX and TEGO_VERSION are always set by tego update
// itself.
var (
	installerShown = []string{"TEGO_BASE_URL", "TEGO_LATEST_URL", "TEGO_API_URL", "TEGO_VERIFY", "TEGO_YES", "TEGO_CHECKSUMS_SHA256"}
	installerQuiet = []string{"TEGO_MAX_TIME", "TEGO_VERBOSE"}
)

// envValue is the value of name in an environment (the last one wins, as in a shell), "" when it is not set.
func envValue(environ []string, name string) string {
	v := ""
	for _, kv := range environ {
		if k, val, ok := strings.Cut(kv, "="); ok && k == name {
			v = val
		}
	}
	return v
}

// absolutePath is a PATH with only its absolute entries: an empty entry or a relative one ("." or "bin") means the folder the
// person happens to be in, where an agent may have put a program of its own.
func absolutePath(path string) string {
	var keep []string
	for _, d := range filepath.SplitList(path) {
		if filepath.IsAbs(d) {
			keep = append(keep, d)
		}
	}
	if len(keep) == 0 {
		return "/usr/bin:/bin"
	}
	return strings.Join(keep, ":")
}

// installerEnvironment is the environment the installer runs in: the person's own, less every TEGO_ variable but the ones the
// installer reads (installerShown and installerQuiet), with a PATH of absolute entries only, TEGO_PREFIX always set to dir (the
// folder this tego runs from) and TEGO_VERSION set to the named version, when there is one. It also returns the settings to show
// as NAME=value, and the TEGO_PREFIX of the environment when it names another folder (it is not used).
func installerEnvironment(environ []string, dir, want string) (env, settings []string, ignoredPrefix string) {
	pass := map[string]bool{}
	for _, n := range append(append([]string(nil), installerShown...), installerQuiet...) {
		pass[n] = true
	}
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" || name == "PATH" || (strings.HasPrefix(name, "TEGO_") && !pass[name]) {
			continue
		}
		env = append(env, kv)
	}
	for _, n := range installerShown {
		if v := envValue(environ, n); v != "" {
			settings = append(settings, n+"="+v)
		}
	}
	if v := envValue(environ, "TEGO_PREFIX"); v != "" && v != dir {
		ignoredPrefix = v
	}
	env = append(env, "PATH="+absolutePath(envValue(environ, "PATH")), "TEGO_PREFIX="+dir)
	if want != "" {
		env = append(env, "TEGO_VERSION="+want)
	}
	return env, settings, ignoredPrefix
}

// installerScriptMax is the longest installer script tego update takes in (the real one is about a hundred kilobytes).
const installerScriptMax = 8 << 20

// installerTools are the two programs tego update starts, each by the absolute path it found, never one found through a
// relative PATH entry: curl, which downloads the script, and sh, which runs it once all of it is here.
type installerTools struct {
	environ        []string
	stdout, stderr io.Writer // nil: this process's own
}

// capWriter keeps what is written to it up to max bytes and fails past that, which ends the download.
type capWriter struct {
	buf bytes.Buffer
	max int
	// tooLong is the error's words past max; the installer's own by default. err is that error, once it happened.
	tooLong string
	err     error
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		if w.tooLong == "" {
			w.tooLong = "the script is longer than tego update takes in"
		}
		w.err = errors.New(w.tooLong)
		return 0, w.err
	}
	return w.buf.Write(p)
}

// lookAbsolute finds the executable regular file name in the absolute entries of the environment's PATH.
func lookAbsolute(name string, environ []string) (string, error) {
	for _, d := range filepath.SplitList(envValue(environ, "PATH")) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New(name + " was not found on your PATH")
}

// fetchInstaller downloads the installer script with curl and returns all of it, or an error: curl failing, a script too long, or
// nothing coming back. A script cut in the middle never gets this far, because curl then fails.
func (t *installerTools) fetchInstaller(ctx context.Context, url string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	curl, err := lookAbsolute("curl", t.environ)
	if err != nil {
		return nil, err
	}
	got := &capWriter{max: installerScriptMax}
	c := proc.Command(curl, "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--", url)
	c.Env = append(append([]string(nil), t.environ...), "PATH="+absolutePath(envValue(t.environ, "PATH")))
	c.Stdout = got
	c.Stderr = t.stderr
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if _, err := proc.Start(c); err != nil {
		return nil, err
	}
	if err := c.Wait(); err != nil {
		if c.ProcessState != nil {
			return nil, fmt.Errorf("curl stopped with status %d", c.ProcessState.ExitCode())
		}
		return nil, err
	}
	if got.buf.Len() == 0 {
		return nil, errors.New("nothing came back")
	}
	return got.buf.Bytes(), nil
}

// runInstaller runs the whole script in /bin/sh on this terminal, in the foreground, so the installer's own questions (it reads
// /dev/tty) and its output reach the person as they do from the guide's line, and returns its exit status.
func (t *installerTools) runInstaller(ctx context.Context, script []byte, env []string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	c := proc.Command("/bin/sh", "-s")
	c.Env = env
	c.Stdin = bytes.NewReader(script)
	c.Stdout, c.Stderr = t.stdout, t.stderr
	if c.Stdout == nil {
		c.Stdout = os.Stdout
	}
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if _, err := proc.Start(c); err != nil {
		return 0, err
	}
	if err := c.Wait(); err != nil {
		if c.ProcessState != nil {
			return c.ProcessState.ExitCode(), nil
		}
		return 0, err
	}
	return 0, nil
}

// realRunningRuns names the runs still going, as tego session list reads them.
func realRunningRuns(ctx context.Context) ([]string, error) {
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return nil, err
	}
	_, sessions, err := allSessions(ctx, m)
	if err != nil && len(sessions) == 0 {
		return nil, err
	}
	var out []string
	for _, s := range sessions {
		if s.running() {
			out = append(out, s.Agent+" ("+s.Run+")")
		}
	}
	return out, nil
}

// shellWord is s as one shell word, quoted only when it holds a character the shell would treat specially.
func shellWord(s string) string {
	if s == "" || s[0] == '-' {
		return shellQuote(s)
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._:@%+=-", r)) {
			return shellQuote(s)
		}
	}
	return s
}
