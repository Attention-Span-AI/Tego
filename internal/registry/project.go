// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/config"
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
// that is untrusted, unreadable, not an absolute path, or to a folder that no longer exists is an error.
func (p Places) ProjectOf(name string) (string, error) {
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
