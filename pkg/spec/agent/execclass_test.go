// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// fakeNode is one place of the fake file tree FileClass reads: its owner, mode and, for a link, its target.
type fakeNode struct {
	uid  uint32
	mode os.FileMode
	to   string
}

type fakeInfo struct {
	name string
	n    fakeNode
}

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() os.FileMode  { return f.n.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.n.mode.IsDir() }
func (f fakeInfo) Sys() any           { return &syscall.Stat_t{Uid: f.n.uid} }

// fakeTree makes FileClass read tree instead of the disk, for the rest of the test.
func fakeTree(t *testing.T, tree map[string]fakeNode) {
	t.Helper()
	oldL, oldR := classLstat, classReadlink
	t.Cleanup(func() { classLstat, classReadlink = oldL, oldR })
	classLstat = func(p string) (fs.FileInfo, error) {
		if n, ok := tree[p]; ok {
			return fakeInfo{path.Base(p), n}, nil
		}
		return nil, fs.ErrNotExist
	}
	classReadlink = func(p string) (string, error) {
		if n, ok := tree[p]; ok && n.mode&os.ModeSymlink != 0 {
			return n.to, nil
		}
		return "", fs.ErrInvalid
	}
}

const (
	rootDir  = os.ModeDir | 0o755
	fakeLink = os.ModeSymlink | 0o777
)

// TestFileClass: a file whose whole way is root's is the system's; the first place on the way that is not root's, or that a
// group or others may write, makes it the invoking user's when that user owns the place and another one's otherwise; a way that
// cannot be read, a relative file and a loop of links are the third class. Nothing here reads the file itself.
func TestFileClass(t *testing.T) {
	const me = 1000
	fakeTree(t, map[string]fakeNode{
		"/run":                           {0, rootDir, ""},
		"/run/current-system":            {0, fakeLink, "/nix/store/sys"},
		"/nix":                           {0, rootDir, ""},
		"/nix/store":                     {0, os.ModeDir | os.ModeSticky | 0o775, ""},
		"/nix/store/sys":                 {0, rootDir, ""},
		"/nix/store/sys/sw":              {0, rootDir, ""},
		"/nix/store/sys/sw/bin":          {0, rootDir, ""},
		"/nix/store/sys/sw/bin/git":      {0, 0o555, ""},
		"/home":                          {0, rootDir, ""},
		"/home/u":                        {me, rootDir, ""},
		"/home/u/.nix-profile":           {me, fakeLink, "/nix/var/nix/profiles/per-user/u/profile"},
		"/home/u/.local":                 {me, rootDir, ""},
		"/home/u/.local/bin":             {me, rootDir, ""},
		"/home/u/.local/bin/git":         {me, 0o755, ""},
		"/home/v":                        {1001, rootDir, ""},
		"/home/v/bin":                    {1001, rootDir, ""},
		"/home/v/bin/git":                {1001, 0o755, ""},
		"/opt":                           {0, rootDir, ""},
		"/opt/shared":                    {0, os.ModeDir | 0o775, ""},
		"/opt/shared/git":                {0, 0o755, ""},
		"/tmp":                           {0, os.ModeDir | os.ModeSticky | 0o777, ""},
		"/tmp/mine":                      {me, rootDir, ""},
		"/tmp/mine/git":                  {me, 0o755, ""},
		"/loop":                          {0, fakeLink, "/loop"},
		"/usr":                           {0, rootDir, ""},
		"/usr/bin":                       {0, rootDir, ""},
		"/usr/bin/git":                   {0, 0o755, ""},
		"/bin":                           {0, fakeLink, "usr/bin"},
		"/rootowned-link-into-yours":     {0, fakeLink, "/home/u/.local/bin"},
		"/rootowned-link-into-yours/git": {me, 0o755, ""},
	})
	for _, c := range []struct {
		name, file, want string
		uid              int
	}{
		{"a system profile through links", "/run/current-system/sw/bin/git", record.ExecClassSystem, me},
		{"a plain system folder", "/usr/bin/git", record.ExecClassSystem, me},
		{"a relative link in a system folder", "/bin/git", record.ExecClassSystem, me},
		{"a link in your home that leads to the store", "/home/u/.nix-profile/bin/git", record.ExecClassYours, me},
		{"a file in your folder", "/home/u/.local/bin/git", record.ExecClassYours, me},
		{"a file in your folder, a link of root's on the way", "/rootowned-link-into-yours/git", record.ExecClassYours, me},
		{"a file in a sticky folder you made", "/tmp/mine/git", record.ExecClassYours, me},
		{"another user's folder", "/home/v/bin/git", record.ExecClassOther, me},
		{"a root folder a group may write", "/opt/shared/git", record.ExecClassOther, me},
		{"a way that does not exist", "/nowhere/git", record.ExecClassOther, me},
		{"a relative file", "bin/git", record.ExecClassOther, me},
		{"a loop of links", "/loop/git", record.ExecClassOther, me},
		{"your own folder, run as root", "/home/u/.local/bin/git", record.ExecClassOther, 0},
	} {
		if got := FileClass(c.file, c.uid); got != c.want {
			t.Errorf("%s: FileClass(%s, %d) = %q, want %q", c.name, c.file, c.uid, got, c.want)
		}
	}
}

// TestElsewhereBindings: the bare exec.allow names that StoreBindings does not list, sorted, each with its class; a name found
// in a store folder, a path entry and a command are not among them.
func TestElsewhereBindings(t *testing.T) {
	fakeTree(t, map[string]fakeNode{
		"/usr": {0, rootDir, ""}, "/usr/bin": {0, rootDir, ""}, "/usr/bin/ls": {0, 0o755, ""}, "/usr/bin/git": {0, 0o755, ""},
		"/home": {0, rootDir, ""}, "/home/u": {1000, rootDir, ""}, "/home/u/bin": {1000, rootDir, ""}, "/home/u/bin/rg": {1000, 0o755, ""},
	})
	rt := &RuleTable{
		PATH: "/nix/store/aaa-jq/bin:/home/u/bin:/usr/bin",
		Exec: []ExecRule{
			{Raw: "jq", Path: "/nix/store/aaa-jq/bin/jq", ByName: true, Source: "exec.allow"},
			{Raw: "rg", Path: "/home/u/bin/rg", ByName: true, Source: "exec.allow"},
			{Raw: "ls", Path: "/usr/bin/ls", ByName: true, Source: "exec.allow"},
			{Raw: "git", Path: "/usr/bin/git", ByName: true, Source: "exec.allow,command"},
			{Raw: "/usr/bin/git", Path: "/usr/bin/git", Source: "exec.allow"},
			{Raw: "node", Path: "/usr/bin/node", ByName: true, Source: "command"},
		},
	}
	want := []ClassedName{
		{"git", "/usr/bin/git", record.ExecClassSystem},
		{"ls", "/usr/bin/ls", record.ExecClassSystem},
		{"rg", "/home/u/bin/rg", record.ExecClassYours},
	}
	if got := rt.ElsewhereBindings(func(f string) string { return FileClass(f, 1000) }); !reflect.DeepEqual(got, want) {
		t.Errorf("ElsewhereBindings = %v, want %v", got, want)
	}
}

// TestFileClassOnTheRealDisk: with no description of the disk, a file in a folder this test made is the invoking user's, one in
// root's /usr/bin is the system's, and a file that is not there is the third class. The first is not asked of a test run as root,
// whose own folders are root's (TestFileClass describes that user's folders).
func TestFileClassOnTheRealDisk(t *testing.T) {
	uid := os.Getuid()
	if uid != 0 {
		f := filepath.Join(t.TempDir(), "jq")
		if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := FileClass(f, uid); got != record.ExecClassYours {
			t.Errorf("a file in a folder of this user's: %q", got)
		}
	}
	if _, err := os.Stat("/usr/bin/env"); err == nil {
		if got := FileClass("/usr/bin/env", uid); got != record.ExecClassSystem {
			t.Errorf("/usr/bin/env: %q", got)
		}
	}
	if got := FileClass("/nonexistent-folder-for-the-class-test/jq", uid); got != record.ExecClassOther {
		t.Errorf("a file that is not there: %q", got)
	}
}
