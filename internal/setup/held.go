// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/registry"
)

// MakeHeldAt makes each of places that is not there: held places of an agent's own folder (agentknow.Needs.Held), as
// slash-separated paths beneath the project folder dir, which root holds. A folder is made empty (0755), a file with
// the text that reads as if it were not there (0600: one holds sign-ins). What is there, of any kind, is left alone,
// and a name that is no held place is passed over. The way is walked as CreateAt walks it, no link followed. It returns
// what it made, relative to dir, a parent before what is in it, and stops at the first failure.
func MakeHeldAt(ctx context.Context, root *sys.FD, dir string, places []string) (made []string, err error) {
	for _, place := range places {
		if err := ctx.Err(); err != nil {
			return made, err
		}
		rel := filepath.Clean(place)
		_, h, ok := agentknow.HeldAt(filepath.ToSlash(rel))
		if !ok {
			continue
		}
		parents, there, err := lookAt(ctx, root, dir, rel)
		made = append(made, parents...)
		if err != nil {
			return made, refusal(err, filepath.Join(dir, rel))
		}
		if there {
			continue
		}
		var m []string
		if h.Folder() {
			m, err = beneath.MkdirAll(ctx, root, dir, rel, 0o755)
		} else {
			m, err = makeHeldFile(ctx, root, dir, rel, h.Text)
		}
		made = append(made, m...)
		if err != nil {
			return made, refusal(err, filepath.Join(dir, rel))
		}
	}
	return made, nil
}

// IgnoreFile keeps what Tego's folders in a project hold (an agent's sessions and sign-in, package caches) out of its git
// repository. The project's own .gitignore stays as it is.
const IgnoreFile = ".tego/.gitignore"

// IgnoreAt makes IgnoreFile in the project folder dir, which root holds, unless something is there. It names itself, the
// folders of ignore (Result.Ignore) and those of every agent, since another one may be set up here later. Other files
// in .tego/, such as rules a team shares, stay in git.
func IgnoreAt(ctx context.Context, root *sys.FD, dir string, ignore []string) error {
	lines := []string{"/.gitignore"}
	add := func(name string) {
		if l := "/" + name; !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
	}
	for _, l := range ignore {
		if name, ok := strings.CutPrefix(l, ".tego/"); ok {
			add(name)
		}
	}
	if len(lines) == 1 {
		return nil
	}
	for i := range agentknow.Agents {
		if n := agentknow.Agents[i].Needs; n != nil {
			add(n.Own + "/")
		}
	}
	if _, err := beneath.MkdirAll(ctx, root, dir, filepath.Dir(IgnoreFile), 0o755); err != nil {
		return err
	}
	_, err := makeHeldFile(ctx, root, dir, IgnoreFile, strings.Join(lines, "\n")+"\n")
	return err
}

// lookAt makes the folder rel lies in where it is missing and says whether anything is at rel: a link counts as there.
func lookAt(ctx context.Context, root *sys.FD, dir, rel string) (made []string, there bool, err error) {
	parent, name := filepath.Split(rel)
	if made, err = beneath.MkdirAll(ctx, root, dir, filepath.Clean(parent), 0o755); err != nil {
		return made, false, err
	}
	at, err := beneath.Walk(root, dir, filepath.Clean(parent))
	if err != nil {
		return made, false, err
	}
	defer func() { _ = at.Close() }() // a path descriptor: nothing to flush
	var st unix.Stat_t
	if err = at.Fstatat(name, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return made, false, nil
	}
	return made, err == nil, err
}

// makeHeldFile makes the file rel with text; one made there meanwhile is left as it is. The name appears with the whole
// text: an agent cannot read an empty settings file, and the rules let no run repair it.
func makeHeldFile(ctx context.Context, root *sys.FD, dir, rel, text string) ([]string, error) {
	parent, name := filepath.Split(rel)
	at, err := beneath.Walk(root, dir, filepath.Clean(parent))
	if err != nil {
		return nil, err
	}
	defer func() { _ = at.Close() }()                                               // a path descriptor: nothing to flush
	folder, err := at.Openat(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0) // one that can be synced
	if err != nil {
		return nil, err
	}
	defer func() { _ = folder.Close() }() // WriteFileAt has synced it
	err = registry.WriteFileAt(folder, name, []byte(text), registry.WriteOptions{Context: ctx, Mode: 0o600})
	if errors.Is(err, unix.EEXIST) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []string{rel}, nil
}

// removeHeldFile removes the file rel beneath root while it is still what makeHeldFile left: a regular file with the
// held place's text and nothing else. Anything else at the name stays.
func removeHeldFile(root *sys.FD, rel string) {
	_, h, ok := agentknow.HeldAt(filepath.ToSlash(rel))
	if !ok || h.Folder() {
		return
	}
	fd, _, err := beneath.Open(context.Background(), root, "", rel, beneath.Options{Flags: unix.O_RDONLY})
	if err != nil {
		return
	}
	f, err := fd.Release(rel)
	if err != nil {
		return
	}
	text, err := io.ReadAll(io.LimitReader(f, int64(len(h.Text))+1))
	_ = f.Close() // only read
	if err != nil || string(text) != h.Text {
		return
	}
	parent, name := filepath.Split(rel)
	at, err := beneath.Walk(root, "", filepath.Clean(parent))
	if err != nil {
		return
	}
	defer func() { _ = at.Close() }()                                     // a path descriptor: nothing to flush
	_ = at.Borrow(func(n int) error { return unix.Unlinkat(n, name, 0) }) // best effort, as RemoveAt's folders
}

// StandsBefore says, for each file of made that the agent reads in place of another one (agentknow.Held.Before), that
// the other one, there in the project folder dir, is not read any more: a person may keep instructions in it.
func StandsBefore(dir string, made []string) []string {
	var out []string
	for _, rel := range made {
		a, h, ok := agentknow.HeldAt(filepath.ToSlash(rel))
		if !ok {
			continue
		}
		for _, name := range h.Before {
			if exists(filepath.Join(dir, filepath.Dir(rel), name)) {
				out = append(out, a.Display+" now reads "+filepath.ToSlash(rel)+", which Tego made empty, in place of "+name+
					" beside it: move what you keep there into it")
				break
			}
		}
	}
	return out
}

// HeldPlaces are the held places among entries (fs.deny_write, as written) that lie in the project folder cwd, relative
// to it: what a run started there makes first.
func HeldPlaces(cwd string, entries []string) []string {
	var out []string
	for _, e := range entries {
		rel := filepath.Clean(e)
		if filepath.IsAbs(rel) {
			var err error
			if rel, err = filepath.Rel(cwd, rel); err != nil {
				continue
			}
		}
		if _, _, ok := agentknow.HeldAt(filepath.ToSlash(rel)); ok && !strings.HasPrefix(e, "~") {
			out = append(out, rel)
		}
	}
	return out
}
