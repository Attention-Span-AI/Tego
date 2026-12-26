// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// systemUnitDirs are the folders of this machine's system service files that an account without root can list.
var systemUnitDirs = []string{"/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// processEUID is the account this tego runs as, the installer's when it asks, a seam for the tests.
var processEUID = os.Geteuid

// userUnitDirs are the folders of the service files every user's own service manager reads.
var userUnitDirs = []string{"/etc/systemd/user", "/usr/local/lib/systemd/user", "/usr/lib/systemd/user"}

// lostServices is what a tego with Basic alone cannot do for the services in the system folders and in the users' ones,
// the home's own included: guards names each service that starts `tego agents` or `tego adopt`, with the command, and
// rootRuns reports a system service that starts a run as root, which gets Basic from now on. It reads the files alone:
// whether a service is enabled is not asked, and a file that cannot be read is passed over. What a script starts, or cron,
// it does not see.
func lostServices(system, users []string, home string) (guards []string, rootRuns bool) {
	if home != "" {
		users = append(slices.Clone(users), filepath.Join(home, ".config", "systemd", "user"))
	}
	for i, dirs := range [][]string{system, users} {
		for _, s := range servicesIn(dirs) {
			switch command, user := s.tegoCommand(); command {
			case "agents", "adopt":
				if g := record.Printable(s.name) + " (tego " + command + ")"; !slices.Contains(guards, g) {
					guards = append(guards, g)
				}
			case "run", "watch", "claude", "codex", "pi":
				rootRuns = rootRuns || i == 0 && (user == "" || user == "root" || user == "0")
			}
		}
	}
	return guards, rootRuns
}

// serviceFiles is one service: its own file first, "" for none here, then the files that add to it (NAME.service.d/*.conf).
type serviceFiles struct {
	name  string
	files []string
}

// servicesIn is the services of dirs, the first folder first. As in systemd, a service's file in an earlier folder stands
// in for one of the same name in a later folder, and the files that add to it count from every folder.
func servicesIn(dirs []string) []serviceFiles {
	var all []serviceFiles
	at := map[string]int{}
	service := func(name string) *serviceFiles {
		i, known := at[name]
		if !known {
			i, at[name] = len(all), len(all)
			all = append(all, serviceFiles{name: name, files: []string{""}})
		}
		return &all[i]
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, d := range entries {
			path := filepath.Join(dir, d.Name())
			if strings.HasSuffix(d.Name(), ".service") {
				if s := service(d.Name()); s.files[0] == "" {
					s.files[0] = path
				}
			} else if name, adds := strings.CutSuffix(d.Name(), ".service.d"); adds {
				more, err := os.ReadDir(path)
				if err != nil {
					continue
				}
				for _, f := range more {
					if strings.HasSuffix(f.Name(), ".conf") {
						s := service(name + ".service")
						s.files = append(s.files, filepath.Join(path, f.Name()))
					}
				}
			}
		}
	}
	return all
}

// tegoCommand is the command of tego that an ExecStart line of the service starts (agents and adopt before any other), ""
// for none, and its User=. An empty ExecStart= takes back the lines before it.
func (s serviceFiles) tegoCommand() (command, user string) {
	for _, path := range s.files {
		for _, line := range strings.Split(strings.ReplaceAll(unitText(path), "\\\n", " "), "\n") {
			key, value, ok := strings.Cut(line, "=")
			switch strings.TrimSpace(key) {
			case "User":
				user = strings.TrimSpace(value)
			case "ExecStart":
				if ok && strings.TrimSpace(value) == "" {
					command = ""
				} else if c := tegoWord(value); command == "" || c == "agents" || c == "adopt" {
					command = c
				}
			}
		}
	}
	return command, user
}

// unitText is the text of the service file at path, "" for one that is not there, no regular file or too large.
func unitText(path string) string {
	if path == "" {
		return ""
	}
	fi, err := os.Stat(path) // a link is followed, as systemd does; a pipe or a device is never opened
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
		return ""
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(text)
}

// tegoWord is the word after the first tego in a command line, however the line gets there (a path, sudo, a shell).
func tegoWord(line string) string {
	words := strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" \t\"';&", r) })
	for i, w := range words[:max(len(words)-1, 0)] {
		if filepath.Base(strings.TrimLeft(w, "@-:+!|")) == "tego" {
			return words[i+1]
		}
	}
	return ""
}
