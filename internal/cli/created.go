// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/setup"
)

// ownIgnoreFile is the one file in a project's .tego folder that Tego wrote for itself.
const ownIgnoreFile = setup.IgnoreFile

// The list of what Tego created on this machine outside its own folders.
//
// Tego writes one line into this list at the moment it makes something that is not its own: the sample project (with a
// digest of each file it wrote), a copy of one of the person's files, a folder that did not exist, the `.tego/` folder
// of a project, and whether linger was off when Tego was installed. `tego uninstall --everything` takes the list back out,
// and only what the list names and what is still as Tego left it: a file that changed since is named and kept.
//
// The list lives in ~/.config/tego/created.json, mode 0600. It is written after Tego's own folders exist, so the
// installer, which runs before Tego does, leaves what it made in a small file beside the programs instead
// (installNoteName), and the first `tego` command that runs adopts it.

// Kinds of thing in the list.
const (
	createdSample   = "sample"        // the test project `tego setup` made: Path, MadeDir, Dirs, Files
	createdBackup   = "backup"        // a copy of a start-up file: Path, Digest
	createdFolder   = "folder"        // a folder Tego had to make: Path
	createdProject  = "project-state" // the .tego folder Tego made in a project (tego rules create, tego claude): Path
	createdNode     = "nodejs"        // the Node.js `tego setup` fetched for an agent, with the agent in it: Path
	createdLogin    = "agent-login"   // the folder `tego setup` made for an agent's own login (agentknow.KeptLogin): Path
	createdLingerAt = "linger-found"  // linger as the installer found it: Linger ("off" or "on"), User; By "tego" only when Tego turned it on
	// The kinds of FeatureData, each a feature's own: the folder it keeps its data in: Path
)

// createdRel is where the list is, under the home.
const createdRel = ".config/tego/created.json"

// createdListMax is the largest list Tego reads: a real one is a few kilobytes, and the file is one that other programs of
// the person's could grow.
const createdListMax = 4 << 20

// installNoteName is the file the installer leaves beside the programs for tego to adopt.
const installNoteName = ".tego-created"

// createdThing is one entry of the list.
type createdThing struct {
	Kind string `json:"kind"`
	Path string `json:"path,omitempty"`
	// At is where Path lay when Tego made it, with the links above it followed, when that is outside the home: a person may
	// keep ~/.local/share on another disk. A removal follows a link out of the home to that place and to no other.
	At     string `json:"at,omitempty"`
	Digest string `json:"digest,omitempty"` // backup: SHA-256 of the copy as it was made
	// sample project only
	MadeDir bool              `json:"made_dir,omitempty"` // the folder did not exist before Tego made it
	Dirs    []string          `json:"dirs,omitempty"`     // folders inside it that Tego made, relative
	Files   map[string]string `json:"files,omitempty"`    // files Tego wrote, relative, with the SHA-256 of what it wrote
	// linger-found only. Linger is a READING of the account's linger when Tego was installed: it proves nothing about who
	// turned it on later. By is "tego" only when Tego itself changed the state from off to on and read it at that moment
	// (never set by the installer's note, which only reads); only then does a removal turn it off. No code of Tego turns
	// linger on today (the guide prints the line for the person to type), so no list holds By yet.
	Linger string `json:"linger,omitempty"`
	User   string `json:"user,omitempty"`
	By     string `json:"by,omitempty"`
}

type createdList struct {
	Version int            `json:"version"`
	Things  []createdThing `json:"things"`
}

func (c *createdList) key(t createdThing) string { return t.Kind + "\x00" + t.Path }

// add puts t in the list; a thing already named (same kind and path) is merged: files Tego wrote are added, and the
// first digest and the first linger reading stay, since they describe the moment of creation.
func (c *createdList) add(t createdThing) {
	for i := range c.Things {
		o := &c.Things[i]
		if c.key(*o) != c.key(t) {
			continue
		}
		o.MadeDir = o.MadeDir || t.MadeDir
		if t.At != "" {
			o.At = t.At
		}
		for _, d := range t.Dirs {
			if !containsString(o.Dirs, d) {
				o.Dirs = append(o.Dirs, d)
			}
		}
		for f, h := range t.Files {
			if o.Files == nil {
				o.Files = map[string]string{}
			}
			if _, ok := o.Files[f]; !ok {
				o.Files[f] = h
			}
		}
		return
	}
	c.Things = append(c.Things, t)
}

func (c *createdList) of(kind string) []createdThing {
	var out []createdThing
	for _, t := range c.Things {
		if t.Kind == kind {
			out = append(out, t)
		}
	}
	return out
}

func (c *createdList) remove(kind, path string) {
	kept := c.Things[:0]
	for _, t := range c.Things {
		if t.Kind == kind && t.Path == path {
			continue
		}
		kept = append(kept, t)
	}
	c.Things = kept
}

// loadCreated reads the list. A home with no list gives an empty one; an unreadable or unrecognised list is an error
// (nothing is guessed from it).
func loadCreated(home string) (*createdList, error) {
	data, err := readGuideDataMax(home, createdRel, false, createdListMax)
	if errors.Is(err, fs.ErrNotExist) {
		return &createdList{Version: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	var c createdList
	if err := json.Unmarshal(data, &c); err != nil || c.Version != 1 {
		return nil, errors.New("the list of what Tego created (" + createdRel + ") is not one this tego reads")
	}
	return &c, nil
}

// saveCreated writes the list, replacing the old one whole.
func saveCreated(home string, c *createdList) error {
	sort.SliceStable(c.Things, func(i, j int) bool {
		if c.Things[i].Kind != c.Things[j].Kind {
			return c.Things[i].Kind < c.Things[j].Kind
		}
		return c.Things[i].Path < c.Things[j].Path
	})
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return replaceGuideFile(home, createdRel, append(b, '\n'), 0o600)
}

// createdLockWait is how long a tego waits for another one's change of the list. An agent may read the list's folder, and
// so can hold its lock: a start of a run waits no longer than this. A variable so a test need not wait as long.
var createdLockWait = 5 * time.Second

var errCreatedBusy = errors.New("another program keeps it locked")

// lockCreated keeps every other tego from changing the list until unlock is called, so that none loses a line another has
// just written. The lock is on the list's folder, since the list itself is replaced whole; create makes that folder.
func lockCreated(home string, create bool) (unlock func(), err error) {
	dir, err := guideParent(home, createdRel, create)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(createdLockWait); ; time.Sleep(20 * time.Millisecond) {
		err := sys.Flock(dir, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = dir.Close() }, nil
		}
		busy := errors.Is(err, unix.EWOULDBLOCK)
		if busy && time.Now().Before(deadline) {
			continue
		}
		_ = dir.Close()
		if busy {
			err = errCreatedBusy
		}
		return nil, err
	}
}

// changeCreated reads the list, has change work on it, and writes it when change says there is something to write.
func changeCreated(home string, change func(*createdList) bool) error {
	unlock, err := lockCreated(home, true)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := loadCreated(home)
	if err != nil || !change(c) {
		return err
	}
	return saveCreated(home, c)
}

// listCreated writes t into the list at once, or says why it could not.
func listCreated(home string, t createdThing) error {
	if at, err := outsideHome(home, t.Path); err == nil && t.Path != "" {
		t.At = at
	}
	return changeCreated(home, func(c *createdList) bool {
		c.add(t)
		return true
	})
}

// recordCreated is listCreated where a failure must not stop what Tego was doing: the list only lets a later removal be
// complete, and a missing line there is a thing a removal asks about instead.
func recordCreated(home string, t createdThing) {
	if home != "" && filepath.IsAbs(home) {
		_ = listCreated(home, t)
	}
}

// outsideHome is where path lies with the links in its parent folders followed, "" when that is inside the home (also
// followed). A path whose folder is not there yet is inside: there is nothing to follow.
func outsideHome(home, path string) (string, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if followed, err := filepath.EvalSymlinks(home); err == nil {
		home = followed
	}
	at := filepath.Join(parent, filepath.Base(path))
	if strings.HasPrefix(at, home+"/") {
		return "", nil
	}
	return at, nil
}

// createdListed reports whether the list, read again, names path as a thing of that kind.
func createdListed(home, kind, path string) bool {
	c, err := loadCreated(home)
	return err == nil && slices.ContainsFunc(c.of(kind), func(t createdThing) bool { return t.Path == path })
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// fileDigest is the SHA-256 of a regular file's bytes ("" when it is not one, or too large to be what Tego wrote).
func fileDigest(path string) string {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<20 {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return sha256Hex(b)
}

// recordBackup lists a copy Tego made of a file of the person's, with its digest.
func recordBackup(home, path string) {
	if d := fileDigest(path); d != "" {
		recordCreated(home, createdThing{Kind: createdBackup, Path: path, Digest: d})
	}
}

// ---- the installer's note -------------------------------------------------------------------------------------

// readInstallNote reads the note the installer left beside the programs (dir/.tego-created), changing nothing. Only the
// installer's own default folder, ~/.local/bin, is read: a note anywhere else is not Tego's. The lines are tab separated:
//
//	folder <path>            a folder the installer made
//	backup <path> <sha256>   a copy of a start-up file the installer made
//	linger <off|on> <user>   linger as the installer found it
//
// A line that names a path outside the home, or is not one of these, is dropped. It returns what the lines name.
func readInstallNote(home, dir string) []createdThing {
	if home == "" || dir != filepath.Join(home, ".local", "bin") {
		return nil
	}
	note := filepath.Join(dir, installNoteName)
	st, err := os.Lstat(note)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return nil
	}
	if uid, ok := ownerOf(st); ok && uid != os.Geteuid() {
		return nil
	}
	b, err := os.ReadFile(note)
	if err != nil {
		return nil
	}
	var out []createdThing
	seenLinger := false
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		switch {
		case len(f) == 2 && f[0] == "folder" && underHome(home, f[1]):
			out = append(out, createdThing{Kind: createdFolder, Path: filepath.Clean(f[1])})
		case len(f) == 3 && f[0] == "backup" && underHome(home, f[1]) && isHexDigest(f[2]):
			out = append(out, createdThing{Kind: createdBackup, Path: filepath.Clean(f[1]), Digest: f[2]})
		case len(f) == 3 && f[0] == "linger" && (f[1] == "off" || f[1] == "on") && f[2] != "" && !strings.ContainsAny(f[2], "/ ") && !seenLinger:
			seenLinger = true
			out = append(out, createdThing{Kind: createdLingerAt, Linger: f[1], User: f[2]})
		}
	}
	return out
}

// adoptInstallNote puts what the note names into the list and removes the note. It reports how many lines it took in; the
// first reading of linger stays, since it describes what the installer found first.
func adoptInstallNote(home, dir string) int {
	things := readInstallNote(home, dir)
	note := filepath.Join(dir, installNoteName)
	if home == "" || dir != filepath.Join(home, ".local", "bin") {
		return 0
	}
	if len(things) > 0 {
		n := 0
		if changeCreated(home, func(c *createdList) bool {
			for _, t := range things {
				if t.Kind == createdLingerAt && len(c.of(createdLingerAt)) > 0 {
					continue
				}
				c.add(t)
				n++
			}
			return true
		}) != nil {
			return 0
		}
		_ = os.Remove(note)
		return n
	}
	if _, err := os.Lstat(note); err == nil {
		_ = os.Remove(note) // a note with nothing in it that Tego may read
	}
	return 0
}

// underHome reports whether path is a clean absolute path strictly inside home.
func underHome(home, path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && strings.HasPrefix(path, home+"/") && !strings.ContainsAny(path, "\x00\n")
}

func isHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// adoptInstallNoteNextToSelf is what a command that starts Tego's own state calls first: it adopts the installer's
// note when this program is the one installed in the default folder.
func adoptInstallNoteNextToSelf(home string) {
	self, err := os.Executable()
	if err != nil {
		return
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	adoptInstallNote(home, filepath.Dir(self))
}

// ---- the sample project ---------------------------------------------------------------------------------------

// sampleState says how a recorded sample project stands now: which recorded files are as Tego wrote them, which
// changed, which are gone, and what else is in the folder (never touched).
type sampleState struct {
	same    []string // files as written, relative
	changed []string // files that differ from what Tego wrote
	extra   []string // files and folders Tego did not write
	// compiled are the copies Python keeps of Tego's own files, each __pycache__ after what is in it.
	compiled []string
	dirs     []string // recorded folders still there, deepest first
}

// localName reports whether rel is a name Tego could have written inside a folder: relative, clean, and staying in it.
func localName(rel string) bool {
	return rel != "" && filepath.IsLocal(filepath.FromSlash(rel)) && filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel))) == rel
}

// sampleNamesOK reports whether every file and folder name in a sample entry is local to the sample's folder. The list is
// checked again when it is used (ADR 0172): a line that names "../work/main.go" is not one Tego wrote.
func sampleNamesOK(t createdThing) bool {
	for rel := range t.Files {
		if !localName(rel) {
			return false
		}
	}
	for _, d := range t.Dirs {
		if !localName(d) {
			return false
		}
	}
	return true
}

// pythonCopy is what follows the module's name in the name of a compiled copy: cpython-312.pyc, cpython-312.opt-1.pyc,
// cpython-312-pytest-8.3.4.pyc.
var pythonCopy = regexp.MustCompile(`^cpython-[0-9]+[a-z0-9.-]*\.pyc$`)

// compiledPython is the files of the folder at path, rel in the sample, when it is a __pycache__ with nothing in it but the
// copies Python compiled of files Tego wrote (tests/test_notes.py gives tests/__pycache__/test_notes.cpython-312.pyc):
// running the sample's tests, as its page says, leaves them. Anything else in it makes it a folder of the person's.
func compiledPython(path, rel string, d fs.DirEntry, known map[string]bool) []string {
	if !d.IsDir() || d.Name() != "__pycache__" {
		return nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		module, rest, _ := strings.Cut(e.Name(), ".")
		if !e.Type().IsRegular() || !pythonCopy.MatchString(rest) || !known[filepath.ToSlash(filepath.Join(filepath.Dir(rel), module+".py"))] {
			return nil
		}
		files = append(files, rel+"/"+e.Name())
	}
	return files
}

func inspectSample(t createdThing) sampleState {
	var s sampleState
	known := map[string]bool{}
	for rel, want := range t.Files {
		if !localName(rel) {
			continue // the caller refuses such an entry; a name that leaves the folder is never looked at
		}
		known[rel] = true
		full := filepath.Join(t.Path, filepath.FromSlash(rel))
		switch got := fileDigest(full); {
		case got == want:
			s.same = append(s.same, rel)
		case got != "" || fileExistsLstat(full):
			s.changed = append(s.changed, rel)
		}
	}
	for _, d := range t.Dirs {
		if !localName(d) {
			continue
		}
		known[d] = true
		if st, err := os.Lstat(filepath.Join(t.Path, filepath.FromSlash(d))); err == nil && st.IsDir() {
			s.dirs = append(s.dirs, d)
		}
	}
	_ = filepath.WalkDir(t.Path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == t.Path {
			return nil
		}
		rel, rerr := filepath.Rel(t.Path, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if known[rel] {
			return nil
		}
		// What a run and the rules keep in .tego goes with that folder (removeSample): it is no file of the person's.
		if name, ok := strings.CutPrefix(rel, ".tego/"); ok && known[".tego"] && projectScratch[name] && d.IsDir() {
			return filepath.SkipDir
		}
		if rel == ownIgnoreFile && known[".tego"] {
			return nil
		}
		if files := compiledPython(p, rel, d, known); len(files) > 0 {
			s.compiled = append(append(s.compiled, files...), rel)
			return filepath.SkipDir
		}
		s.extra = append(s.extra, rel)
		if d.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})
	sort.Strings(s.same)
	sort.Strings(s.changed)
	sort.Strings(s.extra)
	sort.Slice(s.dirs, func(i, j int) bool { return len(s.dirs[i]) > len(s.dirs[j]) })
	return s
}

func fileExistsLstat(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// removeSample takes away what Tego wrote in the sample project and is still as it wrote it, then the folders it made
// when they are empty. includeChanged adds the files the person changed (after a yes to that). It never follows a link,
// never removes anything the list does not name, and returns what stays. The folder is opened once and must be the one the
// plan saw (planned): a folder swapped for a link since is errChangedWhileRunning, and the removals go through the opened
// folder.
func removeSample(t createdThing, planned os.FileInfo, includeChanged bool) (stays []string, err error) {
	if !sampleNamesOK(t) {
		return nil, errors.New("the list's entry for " + t.Path + " is not one Tego could have written")
	}
	root, err := openPlanned(t.Path, planned)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	s := inspectSample(t)
	files := append([]string(nil), s.same...)
	if includeChanged {
		files = append(files, s.changed...)
	}
	// the .tego folder the saved rules made holds a run's own scratch (its state and temporary files): it goes whole, unless
	// something of the person's is in it
	if containsString(t.Dirs, ".tego") {
		if _, e := removeScratchFolder(root, ".tego", nil); e != nil && err == nil {
			err = e
		}
	}
	for _, rel := range files {
		if e := root.Remove(rel); e != nil && !errors.Is(e, fs.ErrNotExist) && err == nil {
			err = e
		}
	}
	for _, rel := range s.compiled {
		_ = root.Remove(rel)
	}
	for _, d := range s.dirs {
		_ = root.Remove(d) // only when empty
	}
	if t.MadeDir {
		_ = os.Remove(t.Path) // only when empty, and a link is removed as a link
	}
	after := inspectSample(t)
	stays = append(stays, after.changed...)
	stays = append(stays, after.extra...)
	return stays, err
}

// sampleScratch are the folders Tego's own steps make inside the sample project after its files: the ones the saved rules ask
// for (.tego with claude and tmp inside it) and the one the demonstration agent writes in (guideDemoOut).
var sampleScratch = []string{".tego", ".tego/claude", ".tego/tmp", guideDemoOut}

// recordSampleGenerated adds to the sample's entry what Tego's own steps made in it since its files were written: the folders
// of sampleScratch that exist, and each file the demonstration agent wrote in guideDemoOut, with its digest. Only for a
// sample Tego made whole (MadeDir): in a folder that was already there the names may be the person's own.
func recordSampleGenerated(home, dir string) {
	if home == "" || !filepath.IsAbs(home) || !fileExistsLstat(filepath.Join(home, createdRel)) {
		return
	}
	gen := createdThing{Kind: createdSample, Path: dir, Files: map[string]string{}}
	for _, d := range sampleScratch {
		if st, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(d))); err == nil && st.IsDir() {
			gen.Dirs = append(gen.Dirs, d)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(dir, guideDemoOut)); err == nil {
		for _, e := range ents {
			if d := fileDigest(filepath.Join(dir, guideDemoOut, e.Name())); d != "" {
				gen.Files[guideDemoOut+"/"+e.Name()] = d
			}
		}
	}
	_ = changeCreated(home, func(c *createdList) bool { // as recordCreated: a failure stops nothing
		if !slices.ContainsFunc(c.of(createdSample), func(t createdThing) bool { return t.Path == dir && t.MadeDir }) {
			return false
		}
		c.add(gen)
		return len(gen.Dirs) > 0 || len(gen.Files) > 0
	})
}
