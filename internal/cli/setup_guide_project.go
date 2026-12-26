// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// projectHere is the folder the person is in when an agent can work there, and otherwise the answer to project's
// question.
func (g *walk) projectHere(name, home string, host guideHost) (string, error) {
	if wd, err := os.Getwd(); err == nil && !host.typedOutside() {
		switch {
		case isProject(wd, home):
			return wd, nil
		case !unixWritable(wd):
			g.detail("You cannot change files in " + record.Printable(tildeHome(wd, home)) + ".")
		}
	}
	return g.project(name, home, host)
}

// isProject reports whether an agent may be given wd as its project without a question: a folder the person can write,
// not their home, and not one below a hidden folder of the home, where programs keep their state, start-up entries and
// logins. Links are followed on both sides: a home may be reached by two paths.
func isProject(wd, home string) bool {
	wd, home = linksFollowed(wd), linksFollowed(home)
	if !offersThisFolder(wd, home) || !unixWritable(wd) || strings.HasPrefix(wd, home+"/.") || holdsSecrets(wd, home) {
		return false
	}
	owner, _ := agentknow.FolderOf(wd)
	return owner == ""
}

// holdsSecrets reports whether dir is, or holds, a place of keys or logins that no rules open: an agent could not start
// in it.
func holdsSecrets(dir, home string) bool {
	return slices.ContainsFunc(agent.BuiltInDenyRead(), func(rel string) bool {
		place := filepath.Join(home, rel)
		return subpath.Within(dir, place) || subpath.Within(place, dir)
	})
}

// project asks which project the agent works in: the test project, this folder (when tego setup runs inside one), or
// another folder by its path.
func (g *walk) project(name, home string, host guideHost) (string, error) {
	wd, _ := os.Getwd()
	inProject := isProject(wd, home) && filepath.Base(wd) != guideSample
	offerMac := macCopyOffered(host)
	switch {
	case macCopyOutdated(host):
		g.detail("To copy a folder from your Mac, run Tego's install line again on the Mac, then tego setup.")
	case host == hostMac && !offerMac:
		g.detail("For a folder of your Mac, type tego setup on your Mac: it copies the folder in.")
	}
	for {
		items := []choice{{name: "Tego test project", desc: "A small app whose test dependency tries to steal a fake secret", recommended: true}}
		if inProject {
			items = append(items, choice{name: "This folder", desc: record.Printable(tildeHome(wd, home))})
		}
		own := choice{name: "My own project", desc: "A folder on this machine"}
		if host == hostMac {
			own.desc = "A folder in Tego's VM"
		}
		if offerMac {
			items = append(items, choice{name: "A folder on my Mac", desc: "Copied into Tego's VM. Later changes on the Mac don't sync"})
		}
		items = append(items, own)
		pick, err := g.chooseOne("Which project should "+name+" work in?", items)
		if err != nil {
			return "", err
		}
		switch items[pick].name {
		case "Tego test project":
			dir, err := g.sampleProject(home)
			if err != nil {
				return "", err
			}
			g.detail("A small app whose test dependency tries to steal a fake secret.")
			g.detail("Files: " + sampleURL)
			return dir, nil
		case "This folder":
			g.ok("Using " + record.Printable(tildeHome(wd, home)))
			return wd, nil
		case "A folder on my Mac":
			dir, err := g.projectFromMac(home)
			var not macCopyNot
			if errors.As(err, &not) {
				// Say why and ask again: without the Mac's choice when the Mac cannot serve it here.
				g.bad(upperFirst(not.why))
				offerMac = !not.withdraw
				continue
			}
			return dir, err
		}
		break
	}
	placeholder := "~/code/my-app"
	if host == hostWindows {
		placeholder = "~/my-app"
	}
	path, err := g.typeText("Path to the project", placeholder, false, func(s string) error {
		_, err := projectPath(s, home, host)
		return err
	})
	if err != nil {
		return "", err
	}
	abs, _ := projectPath(path, home, host)
	g.ok("Using " + record.Printable(tildeHome(abs, home)))
	return abs, nil
}

// sampleProject makes the test project under home, or fills in what is missing, and says which it did. What it makes is
// written into the list of what Tego created (created.go) as it is made: the folder when it did not exist, each file with a
// digest of what was written, so that a removal can tell the files that are still Tego's from the ones the person changed.
func (g *walk) sampleProject(home string) (string, error) {
	dir := filepath.Join(home, guideSample)
	_, statErr := os.Stat(dir)
	made, err := makeSampleRecorded(dir)
	if err != nil {
		return "", fmt.Errorf("making the test project: %w", err)
	}
	made.Kind, made.Path, made.MadeDir = createdSample, dir, statErr != nil
	if len(made.Files) > 0 || len(made.Dirs) > 0 || made.MadeDir {
		recordCreated(home, made)
	}
	if statErr == nil {
		g.ok("Using " + tildeHome(dir, home))
	} else {
		g.ok("Created " + tildeHome(dir, home))
	}
	return dir, nil
}

// projectPath turns a typed path into the project folder, or says in one line what is wrong with it.
func projectPath(s, home string, host guideHost) (string, error) {
	s = strings.TrimSpace(s)
	if host == hostWindows {
		s = windowsLinuxPath(s)
	}
	if host == hostWindows && windowsProjectPath(s) {
		return "", errors.New(`that folder is on Windows. Tego protects folders in Tego's Linux, inside Windows. In File Explorer, paste \\wsl$\tego\home\tego in the address bar, copy your project there, then type ~/my-app here. Or choose the test project`)
	}
	if host == hostWSL && windowsProjectPath(s) {
		if words := windowsPathWords(s, true); words != "" {
			return "", errors.New(words)
		}
	}
	if s == "" {
		return "", errors.New("type the project's path, for example ~/code/my-app")
	}
	abs := expandHome(s, home)
	if !filepath.IsAbs(abs) {
		wd, _ := os.Getwd()
		abs = filepath.Join(wd, abs)
	}
	abs = filepath.Clean(abs)
	fi, err := os.Stat(abs)
	switch {
	case err != nil && host == hostWindows:
		return "", fmt.Errorf(`%s is missing from Tego's Linux, inside Windows. Copy your project using File Explorer at \\wsl$\tego\home\tego, then enter ~/my-app, or choose the test project`, s)
	case err != nil && host == hostMac:
		return "", fmt.Errorf("%s isn't in Tego's VM. To copy a folder of your Mac in, type tego setup on your Mac", s)
	case err != nil:
		return "", fmt.Errorf("%s doesn't exist", s)
	case !fi.IsDir():
		return "", fmt.Errorf("%s is a file, not a folder", s)
	case !offersThisFolder(linksFollowed(abs), linksFollowed(home)):
		return "", errors.New("pick a project folder, not your whole home folder")
	case holdsSecrets(linksFollowed(abs), linksFollowed(home)):
		return "", fmt.Errorf("%s holds keys or logins, which no agent may read; pick a project folder", s)
	case !unixWritable(abs):
		return "", fmt.Errorf("%s is read-only here", s)
	}
	return abs, nil
}

// offersThisFolder reports whether wd may be offered as the project: not the home, not a folder that holds it, not /.
// os.Getwd answers $PWD as given when it names the same folder, so both are cleaned before they are compared.
func offersThisFolder(wd, home string) bool {
	if wd == "" {
		return false
	}
	wd = filepath.Clean(wd)
	return wd != "/" && !subpath.Within(filepath.Clean(home), wd)
}

// unixWritable reports whether this user may create files in dir.
func unixWritable(dir string) bool { return unix.Access(dir, unix.W_OK) == nil }

// expandHome is s with a leading ~ or ~/ taken as home; any other path stays as typed. It is tildeHome's inverse.
func expandHome(s, home string) string {
	if s == "~" || strings.HasPrefix(s, "~/") {
		return filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(s, "~"), "/"))
	}
	return s
}

// tildeHome shows a path under home with ~.
func tildeHome(p, home string) string {
	if home != "" && (p == home || strings.HasPrefix(p, home+"/")) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

// typedPath is p as a word of a command: with ~ where a shell reads that as home and p needs no quotes.
func typedPath(p, home string) string {
	if q := shellword.Quote(p); q != p || os.Getenv("HOME") != home {
		return q
	}
	return tildeHome(p, home)
}

// lastProjectRel is where tego setup keeps the project it set up last, under home: the Mac's tego shell opens there.
const lastProjectRel = ".config/tego/last-project"

// rememberProject records dir as the last project; a failure only means tego shell opens in home. The file is replaced
// through replaceGuideFile, so a link at its name is replaced, never written through.
func rememberProject(home, dir string) {
	_ = replaceGuideFile(home, lastProjectRel, []byte(dir+"\n"), 0o600)
}

// guideSample is the test project's folder, under home.
const guideSample = "tego-sample"

// makeSampleRecorded creates the test project at dir from setup.Sample, or fills in what is missing (it never replaces a file),
// and says what it made: the folders that did not exist (relative to dir) and each file it
// created with the SHA-256 of the bytes it wrote. A file that was already there is not listed: it is the person's.
// Everything is made beneath the folder opened for dir, one component at a time with no link followed
// (internal/platform/beneath), so a link someone put in the folder is refused by name and nothing is made through it.
func makeSampleRecorded(dir string) (createdThing, error) {
	made := createdThing{Files: map[string]string{}}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return made, err
	}
	home, err := beneath.Root(parent)
	if err != nil {
		return made, err
	}
	defer func() { _ = home.Close() }() // a path descriptor: nothing to flush
	ctx := context.Background()
	base := filepath.Base(dir)
	if _, err := beneath.MkdirAll(ctx, home, parent, base, 0o755); err != nil {
		return made, err
	}
	root, err := beneath.Walk(home, parent, base)
	if err != nil {
		return made, err
	}
	defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
	src := setup.Sample()
	err = fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		if d.IsDir() {
			dirs, err := beneath.MkdirAll(ctx, root, dir, p, 0o755)
			made.Dirs = append(made.Dirs, dirs...)
			return err
		}
		b, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		fd, _, err := beneath.Open(ctx, root, dir, p, beneath.Options{Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL, Mode: 0o644})
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		if err != nil {
			return err
		}
		f, err := fd.Release(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			_ = fd.Close() // Release failed; the owner still holds it, and nothing was written
			return err
		}
		_, werr := f.Write(b)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr == nil {
			made.Files[p] = sha256Hex(b)
		}
		return werr
	})
	return made, err
}
