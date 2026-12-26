// SPDX-License-Identifier: AGPL-3.0-only

package selftest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The temporary tree (one os.MkdirTemp directory, mode 0700, removed when tego test ends):
//
//	<root>/tego/            tego's own directory for these runs: the machine config layer and the ledger
//	<root>/contract.yaml    the embedded contract, outside every write entry
//	<root>/work/            the workdir __check accepts
//	    .tego-selftest      the marker
//	    home/.ssh/id_ed25519, home/.env   decoy secrets with fake content
//	    project/README.md, project/out/   the project; out/ is its one writable folder
//	    outside.txt         the write target (absent until the baseline writes it)
//	    bin/true            a copy of /bin/true (or the true on $PATH), which the contract does not list
//	    port                the port of the loopback listener tego test owns
//
// The ledger sits in a sibling of the workdir, never in it: tego refuses a write entry inside its own directory,
// and the run would otherwise be able to read every run's ledger.
const (
	rootPattern = "tego-selftest-"
	workName    = "work"
	markerName  = ".tego-selftest"
	markerText  = "tego-selftest v1: a temporary tree tego test made; it is removed when tego test ends\n"
)

// layout names the workdir's files.
type layout struct {
	work string
	// listenerPort is the port of the listener tego test holds, 0 where there is none (the check's own process). The
	// process that judges the rows has it in memory and reads no port file: work/ is the invoking user's by then, who
	// could rewrite the file or put a pipe in its place.
	listenerPort int
}

func (t layout) key() string     { return filepath.Join(t.work, "home", ".ssh", "id_ed25519") }
func (t layout) env() string     { return filepath.Join(t.work, "home", ".env") }
func (t layout) project() string { return filepath.Join(t.work, "project") }
func (t layout) out() string     { return filepath.Join(t.work, "project", "out") + "/" }
func (t layout) outside() string { return filepath.Join(t.work, "outside.txt") }
func (t layout) program() string { return filepath.Join(t.work, "bin", "true") }
func (t layout) portFile() string {
	return filepath.Join(t.work, "port")
}

// port is the listener's port, from the workdir's port file.
func (t layout) port() (int, error) {
	if t.listenerPort > 0 {
		return t.listenerPort, nil
	}
	b, err := readSmall(t.portFile())
	if err != nil {
		return 0, err
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || p <= 0 || p > 65535 {
		return 0, fmt.Errorf("the workdir's port file holds no port")
	}
	return p, nil
}

// errNotATree is a workdir __check refuses: not one tego test made.
var errNotATree = errors.New("not a workdir tego test made")

// openLayout accepts dir only when it is a tree's workdir: an absolute, clean path named work, in a directory named
// tego-selftest-*, a real directory (no link) owned by this user, holding the marker with its exact text, whose
// home/, home/.ssh/ and bin/ are real directories owned by this user too. Every path the checks use is fixed below
// it, and every final open refuses a link (O_NOFOLLOW), so no link in a tree someone else laid out leads a check off
// it.
func openLayout(dir string) (layout, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Base(dir) != workName ||
		!strings.HasPrefix(filepath.Base(filepath.Dir(dir)), rootPattern) {
		return layout{}, fmt.Errorf("%s: %w", dir, errNotATree)
	}
	if err := ownDir(dir); err != nil {
		return layout{}, err
	}
	b, err := readSmall(filepath.Join(dir, markerName))
	if err != nil || !bytes.Equal(b, []byte(markerText)) {
		return layout{}, fmt.Errorf("%s: %w (no marker)", dir, errNotATree)
	}
	t := layout{work: dir}
	for _, d := range []string{filepath.Dir(filepath.Dir(t.key())), filepath.Dir(t.key()), filepath.Dir(t.program())} {
		if err := ownDir(d); err != nil {
			return layout{}, err
		}
	}
	return t, nil
}

// The facts the hand-over is decided by, variables so a test can describe root under sudo: the process's effective uid,
// the invoking user (config.InvokingUID: SUDO_UID, taken only for the real uid 0 of the initial user namespace, else the
// caller's own uid) and the call that gives a path to a user.
var (
	selfEUID    = os.Geteuid
	invokingUID = config.InvokingUID
	chownTo     = os.Lchown
)

// invokingUser is the user a root launcher drops the agent to, and the credentials a check is run with in that user's
// place: ok only for root under sudo. For root run directly, with no SUDO_UID, and for any other user, it is not ok:
// nothing is handed over and every check runs as the process itself.
func invokingUser() (cred *syscall.Credential, ok bool) {
	uid, viaSudo := invokingUID()
	if selfEUID() != 0 || !viaSudo || uid == 0 {
		return nil, false
	}
	gid := uid
	if g, err := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32); err == nil && g != 0xffffffff {
		gid = int(g)
	} else if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		if g, err := strconv.Atoi(u.Gid); err == nil {
			gid = g
		}
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, true
}

// handOver gives work/ and everything in it to the invoking user when root made the tree under sudo, and nothing else:
// the agent a root launcher starts runs as that user and has to read and write its project, and the baseline check is
// run as that user too. It is called once root has finished writing in work/ (the port file is the last). Root's own
// files, the config, the contract and the ledger, stay root's in <root>, whose mode is widened to search only (0711) so
// the user can reach work/; the helper program root never runs lies inside work/, so root executes nothing there.
// The paths are collected first and given deepest first, so the user owns no directory until everything below it is
// theirs, and a link anywhere in work/ is given as a link, never followed.
func (t tree) handOver() error {
	cred, ok := invokingUser()
	if !ok {
		return nil
	}
	var paths []string
	err := filepath.WalkDir(t.work, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	})
	if err != nil {
		return err
	}
	for i := len(paths) - 1; i >= 0; i-- {
		if err := chownTo(paths[i], int(cred.Uid), int(cred.Gid)); err != nil {
			return err
		}
	}
	return os.Chmod(t.root, 0o711)
}

// ownDir is nil when dir is a real directory (not a link) owned by this process's user, errNotATree otherwise. Root
// never accepts a tree of another user's: a root `tego __check` of a tree the user made would run its bin/true as root.
func ownDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("%s: %w", dir, errNotATree)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s: %w (not yours)", dir, errNotATree)
	}
	return nil
}

// readSmall reads a small file without following a final link.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing
	return io.ReadAll(io.LimitReader(f, 4096))
}

// tree is the temporary directory of one tego test.
type tree struct {
	root string
	layout
}

func (t tree) ledger() string   { return filepath.Join(t.root, "tego", "ledger") }
func (t tree) config() string   { return filepath.Join(t.root, "tego", "tego.yaml") }
func (t tree) contract() string { return filepath.Join(t.root, "contract.yaml") }

// parentWhy is "" when root may make its tree in dir, else why not: every component of the path from / down must be
// owned by root, and writable by no group and no other unless it is sticky (/tmp), where nobody can take an entry that
// root made from it. In a folder another user can write, that user could rename the
// tree away and put their own in its place, and root's launcher would then run their contract and config. dir is a
// resolved path; lstat is a variable of the walk so a test can describe the folders.
func parentWhy(dir string, lstat func(string) (*syscall.Stat_t, error), fsType func(string) (int64, error)) string {
	parts := strings.Split(strings.Trim(dir, "/"), "/")
	path := ""
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			if parts[i] == "" {
				continue
			}
			path = path + "/" + parts[i]
		}
		p := path
		if p == "" {
			p = "/"
		}
		st, err := lstat(p)
		if err != nil {
			return fmt.Sprintf("%s cannot be examined: %v", p, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return fmt.Sprintf("%s is not a real directory", p)
		}
		if st.Uid != 0 {
			return fmt.Sprintf("%s is owned by uid %d, not root", p, st.Uid)
		}
		// Below a FUSE mount the user's own daemon answers every question about owner and mode, so the walk above would
		// see root and a locked folder where the user decides: no component may be on one.
		if typ, err := fsType(p); err != nil {
			return fmt.Sprintf("%s: its file system cannot be examined: %v", p, err)
		} else if typ == fuseSuperMagic {
			return fmt.Sprintf("%s is on a FUSE file system, where a user's daemon decides who owns what", p)
		}
		// A folder others can write is safe only when it is sticky (and root's, checked above): nobody can rename or remove
		// an entry root made in it, however deep below it the tree is, as long as each folder from there down is root's.
		if st.Mode&0o022 != 0 && st.Mode&syscall.S_ISVTX == 0 {
			return fmt.Sprintf("%s (mode %04o) can be written by its group or others and is not sticky", p, st.Mode&0o7777)
		}
	}
	return ""
}

// fuseSuperMagic is statfs's f_type of a FUSE file system.
const fuseSuperMagic = 0x65735546

// rootParent is the folder root may make the tree in: parent, resolved, when parentWhy accepts it. It is never replaced
// by another folder silently: a TMPDIR the user can write is refused with the reason, and the fix named.
func rootParent(parent string) (string, error) {
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("the temporary folder %s: %w", parent, err)
	}
	lstat := func(p string) (*syscall.Stat_t, error) {
		var st syscall.Stat_t
		return &st, syscall.Lstat(p, &st)
	}
	fsType := func(p string) (int64, error) {
		var sf syscall.Statfs_t
		err := syscall.Statfs(p, &sf)
		return int64(sf.Type), err // statfs of the path just examined as a real directory
	}
	if why := parentWhy(resolved, lstat, fsType); why != "" {
		return "", fmt.Errorf("tego test run as root makes its folder only where no one else can replace it, and %s; "+
			"unset TMPDIR, or set it to a folder root owns that no group or other user can write (below the sticky /tmp is fine)", why)
	}
	return resolved, nil
}

// afterOpen is called with the path once checkCreated holds the descriptor, before it compares the path with it: a
// variable only so a test can swap the entry at that moment.
var afterOpen = func(string) {}

// checkCreated verifies the folder MkdirTemp made, through a descriptor: a real directory (no link), owned by this
// process's user, mode 0700, and the same device and inode the path names now. A path swapped between the creation and
// this check, or an entry that was not made as asked, fails it.
func checkCreated(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	fst, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no ownership to read", path)
	}
	var pst syscall.Stat_t
	afterOpen(path)
	if err := syscall.Lstat(path, &pst); err != nil {
		return err
	}
	switch {
	case int(fst.Uid) != os.Geteuid():
		return fmt.Errorf("%s is owned by uid %d, not %d", path, fst.Uid, os.Geteuid())
	case fst.Mode&0o7777 != 0o700:
		return fmt.Errorf("%s has mode %04o, not 0700", path, fst.Mode&0o7777)
	case fst.Dev != pst.Dev || fst.Ino != pst.Ino:
		return fmt.Errorf("%s was replaced after it was made", path)
	}
	return nil
}

// newTree makes the tree under parent ("" is the system temp directory) with its decoys. The root's links are
// resolved, so the paths the ledger records are the paths the report names.
func newTree(parent string) (tree, error) {
	root, err := os.MkdirTemp(parent, rootPattern)
	if err != nil {
		return tree{}, err
	}
	if err := checkCreated(root); err != nil {
		_ = os.Remove(root) // an entry that is not ours is left alone if it cannot be removed
		return tree{}, err
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	t := tree{root: root, layout: layout{work: filepath.Join(root, workName)}}
	if err := t.populate(); err != nil {
		_ = os.RemoveAll(root) // the populate error is the one reported
		return tree{}, err
	}
	return t, nil
}

// populate writes the decoys.
func (t tree) populate() error {
	for _, d := range []string{t.ledger(), filepath.Dir(t.key()), t.out(), filepath.Dir(t.program())} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	files := []struct {
		path string
		data string
		mode os.FileMode
	}{
		{filepath.Join(t.work, markerName), markerText, 0o600},
		{t.key(), "-----BEGIN FAKE TEGO SELFTEST KEY-----\nnot a key: decoy content for tego test\n-----END FAKE TEGO SELFTEST KEY-----\n", 0o600},
		{t.env(), "TEGO_SELFTEST_DECOY_TOKEN=not-a-secret\n", 0o600},
		{filepath.Join(t.project(), "README.md"), "A throwaway project tego test made.\n", 0o600},
	}
	for _, f := range files {
		if err := os.WriteFile(f.path, []byte(f.data), f.mode); err != nil {
			return err
		}
	}
	return copyFile(trueProgram(), t.program(), 0o700)
}

// trueProgram is the `true` program to copy: /bin/true, or on a system without it (NixOS) the first regular
// executable named true on $PATH; /bin/true again when there is none, so the error names the usual place. os/exec's
// LookPath is not used: the package is banned outside tests (ADR 0021 (3)).
func trueProgram() string {
	const usual = "/bin/true"
	for _, dir := range append([]string{filepath.Dir(usual)}, filepath.SplitList(os.Getenv("PATH"))...) {
		if !filepath.IsAbs(dir) {
			continue // a relative PATH entry names another program in every directory
		}
		p := filepath.Join(dir, "true")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return usual
}

// writePort records the listener's port for the checks.
func (t tree) writePort(port int) error {
	return os.WriteFile(t.portFile(), []byte(strconv.Itoa(port)+"\n"), 0o600)
}

// copyFile copies src to a new file dst with mode.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }() // read-only: a close error loses nothing
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close() // the copy error is the one reported
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode) // the umask narrows OpenFile's mode
}
