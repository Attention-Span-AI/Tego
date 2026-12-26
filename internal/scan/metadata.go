// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/scan/catalog"
)

type metadataBudgetKey struct{}
type metadataBudget struct{ remaining int }

// metadataPath pins each component. Only B may resolve links, with eight hops
// across the whole path. O_PATH never opens program or settings contents.
func metadataPath(ctx context.Context, path string, links bool) (*sys.FD, string, error) {
	if !plainPath(path) || filepath.Clean(path) != path {
		return nil, "", errSyntax
	}
	root, err := sys.Own(unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	if err != nil {
		return nil, "", err
	}
	w := &pathWalker{ctx: ctx, links: links, stack: []*sys.FD{root}, parts: strings.Split(strings.TrimPrefix(path, "/"), "/")}
	defer w.closeStack()
	for len(w.parts) > 0 {
		w.steps++
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if w.steps > 512 {
			return nil, "", errLimit
		}
		name := w.parts[0]
		w.parts = w.parts[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			w.up()
			continue
		}
		fd, st, err := w.open(name)
		if err != nil {
			return nil, "", err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			if err := w.expandLink(fd); err != nil {
				return nil, "", err
			}
			continue
		}
		w.names = append(w.names, name)
		if len(w.parts) == 0 {
			target := "/" + strings.Join(w.names, "/")
			if !plainPath(target) {
				_ = fd.Close()
				return nil, "", errSize
			}
			return fd, target, nil
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = fd.Close()
			return nil, "", errType
		}
		w.stack = append(w.stack, fd)
	}
	// A directory such as a link to '/' is still pinned, but never executable.
	fd, err := w.stack[len(w.stack)-1].Openat(".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	return fd, "/" + strings.Join(w.names, "/"), err
}

// pathWalker walks a path one component at a time from "/", holding the directories opened so far.
type pathWalker struct {
	ctx         context.Context
	links       bool
	stack       []*sys.FD // the pinned directories; the first is "/"
	names       []string  // the component names of the stack below "/"
	parts       []string  // the components still to walk
	hops, steps int
}

func (w *pathWalker) closeStack() {
	for _, d := range w.stack {
		_ = d.Close()
	}
}

// up goes to the parent directory; ".." at "/" stays there.
func (w *pathWalker) up() {
	if len(w.stack) > 1 {
		_ = w.stack[len(w.stack)-1].Close()
		w.stack = w.stack[:len(w.stack)-1]
		w.names = w.names[:len(w.names)-1]
	}
}

// open pins the component name of the current directory without following it.
func (w *pathWalker) open(name string) (*sys.FD, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := w.stack[len(w.stack)-1].Openat(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, err
	}
	if err := fd.Fstat(&st); err != nil {
		_ = fd.Close()
		return nil, st, err
	}
	return fd, st, nil
}

// expandLink replaces the symlink fd by its target in the components still to walk. An absolute target restarts
// from "/". Reading links costs from the shared metadata budget, whether it succeeds or not.
func (w *pathWalker) expandLink(fd *sys.FD) error {
	defer func() { _ = fd.Close() }()
	if !w.links {
		return unix.ELOOP
	}
	w.hops++
	if w.hops > 8 {
		return errLimit
	}
	budget, _ := w.ctx.Value(metadataBudgetKey{}).(*metadataBudget)
	if budget != nil && budget.remaining < maxProcText+1 {
		return errLimit
	}
	buf := make([]byte, maxProcText+1)
	n := 0
	err := fd.Borrow(func(raw int) error { var e error; n, e = unix.Readlinkat(raw, "", buf); return e })
	if budget != nil {
		cost := n
		if err != nil {
			cost = maxProcText + 1
		}
		budget.remaining -= cost
	}
	if err != nil {
		return err
	}
	if n > maxProcText {
		return errSize
	}
	target := string(buf[:n])
	if target == "" || !plainPath("/"+strings.TrimPrefix(target, "/")) {
		return errSyntax
	}
	if strings.HasPrefix(target, "/") {
		for len(w.stack) > 1 {
			w.up()
		}
		w.names = nil
	}
	w.parts = append(strings.Split(target, "/"), w.parts...)
	return nil
}

type fileObservation struct {
	RuleID, Name, Path, Target, FileType string
	Mtime                                time.Time
}
type metadataSnapshot struct {
	Programs, Settings []fileObservation
	Sources            []metadataSource
	Limits             []string
}
type metadataSource struct {
	processSource
	Kind string
}

// collectMetadata has no content-reading operation. Fixed catalog paths are
// expanded only one level; PATH is metadata input, never a launch command.
func collectMetadata(ctx context.Context, home, cwd, path string, uid uint32, rows []catalog.Row) metadataSnapshot {
	budget := &metadataBudget{remaining: 1 << 20}
	c := &metadataCollector{
		ctx: context.WithValue(ctx, metadataBudgetKey{}, budget), uid: uid,
		out:     metadataSnapshot{Programs: []fileObservation{}, Settings: []fileObservation{}, Sources: []metadataSource{}, Limits: []string{}},
		seen:    map[string]bool{},
		limited: map[string]bool{},
	}
	dirs := c.searchDirs(path, cwd)
	for _, r := range rows {
		for _, dir := range dirs {
			for _, program := range r.Programs {
				c.inspect("B", filepath.Join(dir, program), r)
			}
		}
		for _, rel := range r.Install {
			c.inspectInstall(filepath.Join(home, rel), strings.HasSuffix(rel, "/*"), r)
		}
		for _, rel := range r.Settings {
			c.inspect("C", filepath.Join(home, rel), r)
		}
	}
	if budget.remaining < maxProcText+1 {
		c.out.Limits = appendUnique(c.out.Limits, "byte-limit")
	}
	return c.out
}

// metadataCollector looks at candidate program and settings paths. Kind B is a program file, kind C a settings file
// or folder of the recipient. Each kind has its own source budget: once it is spent, its later candidates are skipped.
type metadataCollector struct {
	ctx                    context.Context
	uid                    uint32
	out                    metadataSnapshot
	seen                   map[string]bool // kind and path already inspected
	limited                map[string]bool // kinds whose budget is spent
	candidates             int
	sourceBytes, itemBytes int
}

// addSource records the result of looking at path and reports whether the row was kept.
func (c *metadataCollector) addSource(kind, path string, err error) bool {
	if c.limited[kind] {
		return false
	}
	if path != "" && !plainPath(path) {
		path = ""
	}
	v := procSource(path, err, false)
	if errors.Is(err, os.ErrNotExist) {
		v.State = "missing"
		v.Reason = "none"
		v.NotRead = 0
	}
	next := metadataSource{v, kind}
	encoded, _ := json.Marshal(next)
	if len(c.out.Sources) >= 1900 || c.sourceBytes+len(encoded) > 400<<10 {
		c.out.Sources = append(c.out.Sources, metadataSource{procSource("", errLimit, false), kind})
		c.out.Limits = append(c.out.Limits, "source-limit")
		c.limited[kind] = true
		return false
	}
	c.sourceBytes += len(encoded)
	c.out.Sources = append(c.out.Sources, next)
	return true
}

// limit ends the kind's candidates with one limit row and the given limit code.
func (c *metadataCollector) limit(kind, path, code string) {
	if !c.limited[kind] {
		c.addSource(kind, path, errLimit)
		c.out.Limits = append(c.out.Limits, code)
		c.limited[kind] = true
	}
}

// inspect looks at one candidate path once and keeps it as a program or settings item when it is what the kind needs.
func (c *metadataCollector) inspect(kind, path string, r catalog.Row) {
	key := kind + ":" + path
	if c.seen[key] || c.limited[kind] {
		return
	}
	c.seen[key] = true
	if c.ctx.Err() != nil {
		c.addSource(kind, path, c.ctx.Err())
		c.limited[kind] = true
		c.out.Limits = append(c.out.Limits, "deadline")
		return
	}
	c.candidates++
	if c.candidates > 2048 {
		c.limit(kind, path, "file-limit")
		return
	}
	if len(c.out.Programs)+len(c.out.Settings) >= 512 || len(c.out.Sources) >= 1900 {
		c.limit(kind, path, "item-limit")
		return
	}
	v, err := c.observe(kind, path, r)
	if err != nil {
		c.addSource(kind, path, err)
		return
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		c.addSource(kind, path, errUnsupported)
		return
	}
	if c.itemBytes+len(encoded) > 500<<10 {
		c.limit(kind, path, "item-limit")
		return
	}
	if !c.addSource(kind, path, nil) {
		return
	}
	c.itemBytes += len(encoded)
	if kind == "B" {
		c.out.Programs = append(c.out.Programs, v)
	} else {
		c.out.Settings = append(c.out.Settings, v)
	}
}

// observe pins path and reads its metadata, never its content. A program (B) must be an executable regular file and
// may be reached through links; a settings entry (C) must be a regular file or a folder owned by the recipient.
func (c *metadataCollector) observe(kind, path string, r catalog.Row) (fileObservation, error) {
	fd, target, err := metadataPath(c.ctx, path, kind == "B")
	if err != nil {
		return fileObservation{}, err
	}
	defer func() { _ = fd.Close() }()
	var st unix.Stat_t
	if err = fd.Fstat(&st); err != nil {
		return fileObservation{}, err
	}
	typ := st.Mode & unix.S_IFMT
	fileType := "executable"
	if kind == "B" {
		if typ != unix.S_IFREG || st.Mode&0111 == 0 {
			return fileObservation{}, errType
		}
	} else {
		if st.Uid != c.uid {
			return fileObservation{}, errOwner
		}
		switch typ {
		case unix.S_IFREG:
			fileType = "file"
		case unix.S_IFDIR:
			fileType = "directory"
		default:
			return fileObservation{}, errType
		}
	}
	var after unix.Stat_t
	if err = fd.Fstat(&after); err != nil {
		return fileObservation{}, err
	}
	if !sameInode(st, after) {
		return fileObservation{}, errChanged
	}
	name, valid := catalog.ObservedName(r.ID)
	if !valid {
		return fileObservation{}, errSyntax
	}
	v := fileObservation{RuleID: r.ID, Name: name, Path: path, FileType: fileType, Mtime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()}
	if kind == "B" && target != path {
		v.Target = target
	}
	return v, nil
}

// searchDirs lists the PATH directories to look for programs in, then the project's virtual environment. An unsafe
// or relative PATH entry is counted, not kept as a locator.
func (c *metadataCollector) searchDirs(path, cwd string) []string {
	if len(path) > 64<<10 {
		c.addSource("B", "", errLimit)
		c.out.Limits = append(c.out.Limits, "path-limit")
		path = ""
		c.limited["B"] = true
	}
	dirs := []string{}
	excluded := 0
	for _, dir := range strings.Split(path, ":") {
		if c.limited["B"] {
			break
		}
		if !plainPath(dir) || filepath.Clean(dir) != dir {
			excluded++
			continue
		}
		if len(dirs) == 64 {
			c.addSource("B", dir, errLimit)
			c.out.Limits = append(c.out.Limits, "path-limit")
			break
		}
		dirs = append(dirs, dir)
	}
	if excluded > 0 {
		c.out.Sources = append(c.out.Sources, metadataSource{processSource: processSource{State: "excluded", Reason: "scope", NotRead: excluded}, Kind: "B"})
	}
	// A bounded local virtual environment is included without accepting a relative PATH entry.
	if plainPath(cwd) {
		dirs = append(dirs, filepath.Join(cwd, ".venv/bin"))
	}
	return dirs
}

// inspectInstall looks at a fixed install path of a catalog row; one ending in /* stands for each entry of that
// folder (one level only).
func (c *metadataCollector) inspectInstall(path string, glob bool, r catalog.Row) {
	if !glob {
		c.inspect("B", path, r)
		return
	}
	dir := strings.TrimSuffix(path, "/*")
	if c.limited["B"] {
		return
	}
	names, err := catalogGlob(c.ctx, dir)
	if !c.addSource("B", dir, err) {
		return
	}
	c.out.Sources[len(c.out.Sources)-1].Read = 0
	if errors.Is(err, errLimit) {
		c.out.Limits = append(c.out.Limits, "glob-limit")
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		c.out.Limits = append(c.out.Limits, "deadline")
	}
	for _, name := range names {
		c.inspect("B", filepath.Join(dir, name), r)
	}
}

func catalogGlob(ctx context.Context, path string) ([]string, error) {
	pin, _, err := metadataPath(ctx, path, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = pin.Close() }()
	f, err := openDirectoryFile(pin, "scan-catalog-directory", 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return catalogNames(ctx, openCatalogDirectory{f})
}

type catalogDirectory interface {
	names(int) ([]string, error)
	stat() (unix.Stat_t, error)
}
type openCatalogDirectory struct{ file *os.File }

func (d openCatalogDirectory) names(n int) ([]string, error) { return d.file.Readdirnames(n) }
func (d openCatalogDirectory) stat() (unix.Stat_t, error) {
	var st unix.Stat_t
	err := sys.FstatFile(d.file, &st)
	return st, err
}

func catalogNames(ctx context.Context, dir catalogDirectory) ([]string, error) {
	return catalogNamesLimit(ctx, dir, 256)
}

func catalogNamesLimit(ctx context.Context, dir catalogDirectory, limit int) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, e := dir.stat()
	if e != nil {
		return nil, e
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errType
	}
	names, err := dir.names(limit + 1)
	after, e := dir.stat()
	if e != nil {
		return nil, e
	}
	if !sameInode(before, after) {
		return nil, errChanged
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}

	if errors.Is(err, os.ErrNotExist) {
		return nil, errChanged
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > limit {
		names = names[:limit]
		err = errLimit
	} else {
		err = nil
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if !plainPath("/" + name) {
			return nil, errSyntax
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, err
}
