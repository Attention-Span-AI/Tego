// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/setup"
)

// project asks which project the agent works in: the test project, this folder (when tego setup runs inside one), or
// another folder by its path. It reports the folder and whether it is the test project.
func (g *walk) project(name, home string, host guideHost) (string, bool, error) {
	wd, _ := os.Getwd()
	inProject := wd != "" && wd != home && wd != "/" && !strings.HasPrefix(home, wd+"/") && unixWritable(wd) &&
		filepath.Base(wd) != guideSample
	offerMac := macCopyOffered(host)
	for {
		items := []choice{{name: "Tego test project", desc: "A small app whose test dependency tries to steal a fake secret", recommended: true}}
		if inProject {
			items = append(items, choice{name: "This folder", desc: tildeHome(wd, home)})
		}
		own := choice{name: "My own project", desc: "A folder on this machine"}
		if offerMac {
			items = append(items, choice{name: "A folder on my Mac", desc: "Copied into Tego's VM. Later changes on the Mac don't sync"})
			own.desc = "A folder in Tego's VM"
		}
		items = append(items, own)
		pick, err := g.chooseOne("Which project should "+name+" work in?", items)
		if err != nil {
			return "", false, err
		}
		switch items[pick].name {
		case "Tego test project":
			dir, err := g.sampleProject(home)
			if err != nil {
				return "", false, err
			}
			g.detail("A small app whose test dependency tries to steal a fake secret.")
			g.detail("Files: " + sampleURL)
			return dir, true, nil
		case "This folder":
			g.ok("Using " + tildeHome(wd, home))
			return wd, false, nil
		case "A folder on my Mac":
			dir, err := g.projectFromMac(home)
			if errors.Is(err, errMacCopyGone) {
				// The Mac's command stopped answering: say so, and ask again without the choice it serves.
				g.bad(upperFirst(err.Error()))
				offerMac = false
				continue
			}
			return dir, false, err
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
		return "", false, err
	}
	abs, _ := projectPath(path, home, host)
	g.ok("Using " + tildeHome(abs, home))
	return abs, false, nil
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
	case err != nil && host != hostLinux:
		return "", fmt.Errorf("%s isn't in Tego's VM. Copy or clone it into the VM first", s)
	case err != nil:
		return "", fmt.Errorf("%s doesn't exist", s)
	case !fi.IsDir():
		return "", fmt.Errorf("%s is a file, not a folder", s)
	case abs == home || abs == "/":
		return "", errors.New("pick a project folder, not your whole home folder")
	case !unixWritable(abs):
		return "", fmt.Errorf("%s is read-only here", s)
	}
	return abs, nil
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

// lastProjectRel is where tego setup keeps the project it set up last, under home: the Mac's tego shell opens there.
const lastProjectRel = ".config/tego/last-project"

// rememberProject records dir as the last project; a failure only means tego shell opens in home.
func rememberProject(home, dir string) {
	p := filepath.Join(home, lastProjectRel)
	if os.MkdirAll(filepath.Dir(p), 0o700) == nil {
		_ = os.WriteFile(p, []byte(dir+"\n"), 0o600)
	}
}

// guideSample is the test project's folder, under home.
const guideSample = "tego-sample"

// makeSampleRecorded creates the test project at dir from setup.Sample, or fills in what is missing (it never replaces a file),
// and says what it made: the folders that did not exist (relative to dir) and each file it
// created with the SHA-256 of the bytes it wrote. A file that was already there is not listed: it is the person's.
func makeSampleRecorded(dir string) (createdThing, error) {
	src := setup.Sample()
	made := createdThing{Files: map[string]string{}}
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if d.IsDir() {
			_, statErr := os.Lstat(dst)
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return err
			}
			if statErr != nil && p != "." {
				made.Dirs = append(made.Dirs, p)
			}
			return nil
		}
		b, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		if err != nil {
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
