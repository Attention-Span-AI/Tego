// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestReviewViewLeavesOutTheSessionInventoryAndNothingElse: between two compiles of one contract the user's session
// folder changes as a desktop's does: a pipe appears, a folder gets a dangling link, a gpg-agent of another GNUPGHOME
// and the user's own bind their ssh sockets, a keyring's folder is made. The table a run takes holds all of it; the
// views a review is bound to (ReviewView) are equal, at each tier a table can be compiled for, whether the contract
// writes beside the session folder or into it. The view differs from its table in the fields reviewLeftOut names and
// in no other, and in those it leaves out the session's rows only.
func TestReviewViewLeavesOutTheSessionInventoryAndNothingElse(t *testing.T) {
	t.Parallel()
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		for _, over := range []bool{false, true} {
			name := string(tier) + ", the contract writes beside the session folder"
			if over {
				name = string(tier) + ", the contract writes a folder of the session folder"
			}
			t.Run(name, func(t *testing.T) {
				f := newFixture(t)
				session := filepath.Join(f.root, "session")
				app := filepath.Join(session, "app")
				for _, d := range []string{"gnupg/d.other", "app/units"} {
					if err := os.MkdirAll(filepath.Join(session, d), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				text := "version: 0\nname: a\ncommand: [python]\nfs:\n  write: [\"out/\"]\n"
				// Left out of the view by field: what a row of the session inventory leaves in the table.
				leftOut := []string{"Builtins.PeerNames", "Builtins.PeerSockets", "FS"}
				if over {
					text = "version: 0\nname: a\ncommand: [python]\nfs:\n  write: [\"out/\", \"" + app + "/\"]\n"
					leftOut = slices.Sorted(maps.Keys(reviewLeftOut))
				}
				c := f.load(text)
				opts := []CompileOption{WithRuntimeDir(session), WithTiers(tier)}
				first, _ := f.compile(c, opts...)

				pipe, units, keyring := filepath.Join(app, "a-pipe"), filepath.Join(app, "units"), filepath.Join(session, "keyring")
				other, own := filepath.Join(session, "gnupg", "d.other", "S.gpg-agent.ssh"), filepath.Join(session, "gnupg", "S.gpg-agent.ssh")
				if err := unix.Mkfifo(pipe, 0o600); err != nil {
					t.Fatal(err)
				}
				for _, s := range []string{other, own} {
					if err := unix.Mknod(s, unix.S_IFSOCK|0o600, 0); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink("0123456789abcdef", filepath.Join(units, "invocation:x.scope")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(keyring, 0o700); err != nil {
					t.Fatal(err)
				}
				after, _ := f.compile(c, opts...)
				count := func(rt *RuleTable, p string) (n int) {
					for _, s := range rt.Builtins.PeerSockets {
						if s == p {
							n++
						}
					}
					return n
				}
				pinned := func(rt *RuleTable, parent string) bool {
					return slices.ContainsFunc(rt.Builtins.PeerNames, func(n BuiltinName) bool { return n.Parent == parent })
				}
				if findFS(after, FSDenyRead, pipe) == nil || findFS(after, FSDenyRead, units) == nil || count(after, other) != 1 ||
					count(first, own) != 1 || count(after, own) != 2 || pinned(first, keyring) || !pinned(after, keyring) ||
					!pinned(first, filepath.Dir(own)) {
					t.Fatalf("the run's table does not hold the session's pipe, folder, sockets and pins as the test takes them: it holds nothing\n%+v\n%+v",
						after.Builtins.PeerSockets, after.Builtins.PeerNames)
				}
				view := after.ReviewView()
				if d := fieldsThatDiffer(first.ReviewView(), view); len(d) != 0 {
					t.Errorf("the views of two compiles differ in %v though only the session folder changed", d)
				}
				if findFS(after, FSDenyRead, pipe) == nil || count(after, other) != 1 || count(after, own) != 2 || !pinned(after, keyring) {
					t.Error("taking the view changed the table it was taken of")
				}

				// The view is the table but for the session's rows, named here by their places and not by the view's own rule:
				// the pipe's and the folder's rows, the socket found of another GNUPGHOME, the entry found of the user's own
				// beside the one every table holds by name, and each pin of a socket in the session folder.
				want, builtins := *after, *after.Builtins
				want.FS = kept(after.FS, func(r FSRule) bool { return r.Path != pipe && r.Path != units })
				want.Reads.Nested = kept(after.Reads.Nested, func(n NestedRead) bool { return n.Path != pipe && n.Path != units })
				found := false
				builtins.PeerSockets = kept(builtins.PeerSockets, func(p string) bool {
					second := p == own && found
					found = found || p == own
					return p != other && !second
				})
				builtins.PeerNames = kept(builtins.PeerNames, func(n BuiltinName) bool { return !strings.HasPrefix(n.Parent, session) })
				want.Builtins = &builtins
				if d := fieldsThatDiffer(view, &want); len(d) != 0 {
					t.Errorf("the view leaves out more, or less, than the session's pipe, folder, sockets and pins, in %v", d)
				}
				nested := 0
				if over {
					nested = 2
				}
				if len(after.FS)-len(view.FS) != 2 || len(after.Reads.Nested)-len(view.Reads.Nested) != nested || count(view, own) != 1 ||
					len(after.Builtins.PeerSockets)-len(view.Builtins.PeerSockets) != 2 {
					t.Errorf("the view left out %d fs rows, %d reads beneath a write entry and %d peer sockets, want 2, %d and 2; it holds the user's own gpg-agent's socket %d times, want once",
						len(after.FS)-len(view.FS), len(after.Reads.Nested)-len(view.Reads.Nested),
						len(after.Builtins.PeerSockets)-len(view.Builtins.PeerSockets), nested, count(view, own))
				}

				// Field by field: what differs between the table and its view is what reviewLeftOut names.
				if d := fieldsThatDiffer(after, view); !slices.Equal(d, leftOut) {
					t.Errorf("the view differs from its table in %v, want %v: a field left out is named in reviewLeftOut, and no other", d, leftOut)
				}
			})
		}
	}
}

// A session folder reached through a link holds each named ssh agent's socket by its name in both spellings, whether it runs or
// not: a view that kept a socket the inventory found beneath the folder's real path would refuse a Save because the agent started.
func TestReviewViewLeavesOutAnAgentFoundInALinkedSessionFolder(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	real, linked := filepath.Join(f.root, "persist"), filepath.Join(f.root, "session")
	if err := os.MkdirAll(filepath.Join(real, "keyring"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, linked); err != nil {
		t.Fatal(err)
	}
	c := f.load("version: 0\nname: a\ncommand: [python]\nfs:\n  write: [\"out/\"]\n")
	before, _ := f.compile(c, WithRuntimeDir(linked), WithTiers(backend.TierLandlock))
	socket := filepath.Join(real, "keyring", "ssh")
	if err := unix.Mknod(socket, unix.S_IFSOCK|0o600, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := f.compile(c, WithRuntimeDir(linked), WithTiers(backend.TierLandlock))
	if len(after.Builtins.PeerSockets) == len(before.Builtins.PeerSockets) {
		t.Fatalf("the inventory did not find %s: the test holds nothing\n%v", socket, after.Builtins.PeerSockets)
	}
	if d := fieldsThatDiffer(before.ReviewView(), after.ReviewView()); len(d) != 0 {
		t.Errorf("the views differ in %v though only an agent's socket came", d)
	}
	if !reflect.DeepEqual(before.Builtins.PeerNames, after.Builtins.PeerNames) {
		t.Errorf("the pins differ:\n%v\n%v", before.Builtins.PeerNames, after.Builtins.PeerNames)
	}
}

// kept is the elements of s that keep holds, in a slice of their own: nil when there is none, as a compile leaves it.
func kept[T any](s []T, keep func(T) bool) []T {
	var out []T
	for _, e := range s {
		if keep(e) {
			out = append(out, e)
		}
	}
	return out
}

// fieldsThatDiffer names the fields in which two tables differ, sorted. A field reviewLeftOut names a part of
// ("Builtins.PeerSockets") is compared part by part, every other field whole.
func fieldsThatDiffer(a, b *RuleTable) []string {
	var out []string
	av, bv := reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
	for i := range av.NumField() {
		name := av.Type().Field(i).Name
		inParts := slices.ContainsFunc(slices.Collect(maps.Keys(reviewLeftOut)), func(k string) bool { return strings.HasPrefix(k, name+".") })
		x, y := av.Field(i), bv.Field(i)
		if inParts && x.Kind() == reflect.Pointer {
			if x.IsNil() || y.IsNil() {
				inParts = false
			} else {
				x, y = x.Elem(), y.Elem()
			}
		}
		if !inParts {
			if !sameFact(x, y) {
				out = append(out, name)
			}
			continue
		}
		for j := range x.NumField() {
			if !sameFact(x.Field(j), y.Field(j)) {
				out = append(out, name+"."+x.Type().Field(j).Name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// sameFact reports whether two addressable values are deeply equal, a value of an unexported field as well (read
// through its address: a test's way to a field reflection otherwise withholds).
func sameFact(a, b reflect.Value) bool {
	open := func(v reflect.Value) any {
		return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem().Interface()
	}
	return reflect.DeepEqual(open(a), open(b))
}

// TestReviewLeftOutNamesFieldsOfTheTable: each key of reviewLeftOut is a field of the table, or a field of a struct
// the table holds, by its name.
func TestReviewLeftOutNamesFieldsOfTheTable(t *testing.T) {
	for key := range reviewLeftOut {
		typ := reflect.TypeFor[RuleTable]()
		for part := range strings.SplitSeq(key, ".") {
			if typ.Kind() == reflect.Pointer {
				typ = typ.Elem()
			}
			f, ok := typ.FieldByName(part)
			if typ.Kind() != reflect.Struct || !ok {
				t.Fatalf("reviewLeftOut names %s, and %s is no field of %s", key, part, typ)
			}
			typ = f.Type
		}
	}
}
