// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// An agent's project is the folder tego setup chose for it, so tego run, tego rules check and tego rules edit by the
// agent's name work there from any folder. It is a fact of this machine, not of the rules: the rules stay portable,
// and the link lives beside them in the user registry, <registry>/agents/<name>.project, one absolute path. It is
// read the way an entry is (entryIn): through agents/ as an os.Root, the file and both directories trusted, so only
// the person (or root) can point an agent's runs at another folder.

// ErrProjectGone is a link to a folder that no longer exists.
var ErrProjectGone = errors.New("project gone")

// ProjectExt is the link file's extension beside <name>.yaml.
const ProjectExt = ".project"

// ProjectOf is the project folder linked to the agent name in the user registry, "" when there is no link. A link
// that is untrusted, unreadable, not an absolute path, or to a folder that no longer exists is an error, and so is a
// folder an agent under other rules may have moved (LedBy).
func (p Places) ProjectOf(name string) (string, error) {
	dir, err := p.linkedTo(name)
	if err != nil || dir == "" {
		return "", err
	}
	if link, other := p.LedBy(name, dir); link != "" {
		return "", &Error{Code: CodeEntry, Path: filepath.Join(p.User, AgentsDir, name+ProjectExt),
			What: fmt.Sprintf("%s's project %s goes through the link %s, which an agent under the rules %s may have made", name, dir, link, other),
			Fix:  "remove the link if you did not make it; if it is yours, run tego setup in the folder it leads to", Err: ErrProjectGone}
	}
	return dir, nil
}

// Holder is the project whose .tego/agents holds the rules file at path, "" for a file elsewhere.
func Holder(path string) string {
	dir, ok := strings.CutSuffix(filepath.Dir(path), "/"+ProjectDir+"/"+AgentsDir)
	if !ok {
		return ""
	}
	return dir
}

// Projects are the folders ProjectOf answers for the user registry's rules, by name, their links followed.
func (p Places) Projects() map[string]string {
	p = p.ReadOnce()
	out := p.linkedProjects()
	for name := range out {
		dir, _ := p.linkedTo(name)
		if link, _ := p.LedBy(name, dir); link != "" {
			delete(out, name)
		}
	}
	return out
}

// linkedProjects are the folders the user registry's rules are linked to, wherever links lead now, by name.
func (p Places) linkedProjects() map[string]string {
	out := make(map[string]string)
	for _, name := range (Places{User: p.User}).AllNames() {
		if dir, err := p.linkedTo(name); err == nil && dir != "" {
			if at, err := filepath.EvalSymlinks(dir); err == nil {
				out[name] = at
			}
		}
	}
	return out
}

// OtherWork are the folders that agents under the user registry's rules may change, but for the rules called own.
func (p Places) OtherWork(own string) []agent.WorkPlace {
	var out []agent.WorkPlace
	for _, w := range p.work() {
		if w.Rules != own {
			out = append(out, w)
		}
	}
	return out
}

// workOnce is what ReadOnce keeps.
type workOnce struct {
	do     sync.Once
	places []agent.WorkPlace
}

// ReadOnce is p for one piece of work that asks for many names: the other rules are read the first time only.
func (p Places) ReadOnce() Places {
	if p.once == nil {
		p.once = new(workOnce)
	}
	return p
}

// work are the folders that agents under the user registry's rules may change, wherever links lead now: the project the
// rules are linked to and what their entries name outside of it. In the order of the names.
func (p Places) work() []agent.WorkPlace {
	if p.once == nil {
		return p.readWork()
	}
	p.once.do.Do(func() { p.once.places = p.readWork() })
	return p.once.places
}

func (p Places) readWork() (out []agent.WorkPlace) {
	projects := p.linkedProjects()
	for _, name := range (Places{User: p.User}).AllNames() {
		project := projects[name]
		if project != "" {
			out = append(out, agent.WorkPlace{Rules: name, Dir: project})
		}
		if e, err := entryIn(p.User, name, User, p.UID); err == nil && e != nil {
			for _, dir := range givenBy(e.Data, p.Home, project) {
				out = append(out, agent.WorkPlace{Rules: name, Dir: dir})
			}
		}
	}
	return out
}

// givenBy are the places outside of the project that the fs.write and fs.ask entries of a rules file name, up to a
// wildcard, links followed. What a profile brings is not looked for (ADR 0207).
func givenBy(data []byte, home, project string) (places []string) {
	var doc struct {
		FS struct {
			Write []string `yaml:"write"`
			Ask   []string `yaml:"ask"`
		} `yaml:"fs"`
	}
	// What can be read counts: a file with a fault starts no agent until it is mended.
	_ = config.GuardYAML(func() error { return yaml.Unmarshal(data, &doc) })
	for _, e := range slices.Concat(doc.FS.Write, doc.FS.Ask) {
		switch {
		case e == "~" || strings.HasPrefix(e, "~/"):
			e = home + e[1:]
		case !filepath.IsAbs(e) && project != "":
			e = project + "/" + e
		}
		if i := strings.IndexAny(e, "*?["); i >= 0 {
			e = e[:strings.LastIndexByte(e[:i], '/')+1]
		}
		if !filepath.IsAbs(e) {
			continue // from the home or the project, and neither is known
		}
		if at, err := filepath.EvalSymlinks(e); err == nil && !(project != "" && subpath.Within(at, project)) {
			places = append(places, at)
		}
	}
	return places
}

// LedBy is the first link on the way to the folder dir that lies where agents under other rules than those called name
// may write, with the name of those rules, "" for none: one of them may have put the link there. The other rules are
// read only when there is a link, which most ways have not.
func (p Places) LedBy(name, dir string) (link, rules string) {
	for _, l := range linksOnTheWay(dir) {
		for _, w := range p.ReadOnce().work() {
			if w.Rules != name && subpath.Within(filepath.Dir(l), w.Dir) {
				return l, w.Rules
			}
		}
	}
	return "", ""
}

// linksOnTheWay are the links the walk to dir goes through, but for those in /, which are the system's.
func linksOnTheWay(dir string) (links []string) {
	agent.ResolveUnixPlace(dir, func(at string) (string, error) {
		to, err := agent.ReadPlaceLink(at)
		if err == nil && filepath.Dir(at) != "/" {
			links = append(links, at)
		}
		return to, err
	})
	return links
}

// linkedTo is the folder the link file of name holds, "" for none.
func (p Places) linkedTo(name string) (string, error) {
	if p.User == "" || !IsName(name) {
		return "", nil
	}
	r, err := os.OpenRoot(p.User)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", &Error{Code: CodeEntry, Path: p.User, What: fmt.Sprintf("the user registry %s cannot be read: %v", p.User, err),
			Fix: "give the contract's path", Err: err}
	}
	defer func() { _ = r.Close() }()
	ar, err := r.OpenRoot(AgentsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", &Error{Code: CodeEntry, Path: filepath.Join(p.User, AgentsDir), What: err.Error(), Fix: "give the contract's path", Err: err}
	}
	defer func() { _ = ar.Close() }()
	rel := name + ProjectExt
	path := filepath.Join(p.User, AgentsDir, rel)
	f, _, data, err := readEntry(ar, rel, path, AgentsDir+"/")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer func() { _ = f.Close() }()
	if err := config.CheckTrusted(f, path, p.UID); err != nil {
		return "", untrustedError("project link", path, err)
	}
	for _, d := range []struct {
		r    *os.Root
		path string
	}{{ar, filepath.Join(p.User, AgentsDir)}, {r, filepath.Clean(p.User)}} {
		df, err := d.r.Open(".")
		if err != nil {
			return "", &Error{Code: CodeEntry, Path: d.path, What: err.Error(), Fix: "give the contract's path", Err: err}
		}
		err = config.CheckTrusted(df, d.path, p.UID)
		_ = df.Close()
		if err != nil {
			return "", untrustedError("registry directory", d.path, err)
		}
	}
	dir := strings.TrimSpace(string(data))
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", &Error{Code: CodeEntry, Path: path, What: fmt.Sprintf("%s does not hold an absolute folder", path),
			Fix: "run tego setup again to link " + name + " to its project", Err: errors.New("bad project link")}
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", &Error{Code: CodeEntry, Path: path, What: fmt.Sprintf("%s's project %s is gone", name, dir),
			Fix: "run tego setup again to link " + name + " to its project, or give the contract's path", Err: ErrProjectGone}
	}
	return dir, nil
}

// WriteProject links the agent name in the user registry to the absolute folder dir, replacing an earlier link. The
// agents folder must already exist: it holds the agent's rules.
func WriteProject(user, name, dir string) error {
	if !IsName(name) {
		return fmt.Errorf("%q is not an agent name", name)
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s is not an absolute folder", dir)
	}
	agents := filepath.Join(user, AgentsDir)
	tmp, err := os.CreateTemp(agents, "."+name+ProjectExt+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone after the rename; left only on a failure
	if _, err := tmp.WriteString(filepath.Clean(dir) + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(agents, name+ProjectExt))
}
