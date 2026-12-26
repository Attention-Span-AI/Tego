// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// askedSource serves every name of files and keeps who asked for it. Its Resolve fails the test: the loader must say who
// asks.
type askedSource struct {
	t     *testing.T
	files map[string]string
	asked map[string]Asker
}

func (s askedSource) Resolve(name string) (string, []byte, error) {
	s.t.Errorf("%s was asked for without saying for which contract", name)
	return "", nil, os.ErrNotExist
}

func (s askedSource) ResolveFor(_ context.Context, who Asker, name string, _ int64) (string, []byte, error) {
	who.Chain = slices.Clone(who.Chain)
	s.asked[name] = who
	data, ok := s.files[name]
	if !ok {
		return "", nil, os.ErrNotExist
	}
	return "asked/" + name + ".yaml", []byte(data), nil
}

const askingContract = "version: 0\nname: a\nextends: part\ncommand: [x]\n"

// TestLoaderSaysWhichFileAsks: a source that wants to know is told the file that was opened, whatever the spelling: a
// link is the file it leads to, a copy is another file, and what is no file has no place.
func TestLoaderSaysWhichFileAsks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	contract, copied := filepath.Join(dir, "real", "agent.yaml"), filepath.Join(dir, "copy.yaml")
	for _, p := range []string{contract, copied} {
		if err := os.WriteFile(p, []byte(askingContract), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link, folder := filepath.Join(dir, "link.yaml"), filepath.Join(dir, "folder")
	if err := errors.Join(os.Symlink(contract, link), os.Symlink("real", folder), os.Symlink(contract, filepath.Join(dir, "real", "<stdin>"))); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(dir, "real"))

	load := func(path string) func(ProfileSource) error {
		return func(s ProfileSource) error { _, _, err := Load(path, s); return err }
	}
	loadBytes := func(path string) func(ProfileSource) error {
		return func(s ProfileSource) error { _, _, err := LoadBytes(path, []byte(askingContract), s); return err }
	}
	for name, tc := range map[string]struct {
		load func(ProfileSource) error
		want string
	}{
		"the file":                  {load(contract), contract},
		"a relative spelling":       {load("agent.yaml"), contract},
		"a dotted spelling":         {load(folder + "/../real/./agent.yaml"), contract},
		"a link to the file":        {load(link), contract},
		"a link to its folder":      {load(filepath.Join(folder, "agent.yaml")), contract},
		"a copy":                    {load(copied), copied},
		"its bytes":                 {loadBytes(contract), contract},
		"its bytes, by a link":      {loadBytes(link), contract},
		"its bytes, by a short one": {loadBytes("agent.yaml"), contract},
		"a copy's bytes":            {loadBytes(copied), copied},
		"standard input":            {loadBytes("<stdin>"), ""}, // a link of that name leads to the contract
		"a label":                   {loadBytes("proposal.yaml"), ""},
		"a file that is not there":  {loadBytes(filepath.Join(dir, "none.yaml")), ""},
		"its bytes, within a bound": {func(s ProfileSource) error { return loadWithin(contract, s) }, contract},
	} {
		t.Run(name, func(t *testing.T) {
			// As the only source, and behind another one of a chain.
			alone := askedSource{t, map[string]string{"part": "fs:\n  write: [/a]\n"}, map[string]Asker{}}
			chained := askedSource{t, alone.files, map[string]Asker{}}
			for how, tc2 := range map[string]struct {
				src ProfileSource
				got askedSource
			}{"alone": {alone, alone}, "in a chain": {(&ProfileChain{}).WithDir(mapSource{}).WithDir(chained), chained}} {
				if err := tc.load(tc2.src); err != nil {
					t.Fatalf("%s: %v", how, err)
				}
				if got := tc2.got.asked["part"]; got.File != tc.want || len(got.Chain) != 0 {
					t.Errorf("%s: asked for by %+v, want the file %q and no profile between", how, got, tc.want)
				}
			}
		})
	}
}

func loadWithin(path string, s ProfileSource) error {
	limits := LoadLimits{SourceBytes: 1 << 20, Profiles: 8, ExpandedBytes: 1 << 20, Diagnostics: 8, DiagnosticBytes: 1 << 10}
	_, _, err := LoadBytesBounded(context.Background(), path, []byte(askingContract), s, limits)
	return err
}

// TestLoaderSaysByWhichChain: a name a profile extends is asked for with the profiles that led to it.
func TestLoaderSaysByWhichChain(t *testing.T) {
	s := askedSource{t, map[string]string{"part": "extends: team\n", "team": "extends: root\n", "root": "fs:\n  write: [/a]\n"}, map[string]Asker{}}
	if _, _, err := LoadBytes("c.yaml", []byte(askingContract), s); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"part": "", "team": "part", "root": "part,team"} {
		if got := strings.Join(s.asked[name].Chain, ","); got != want {
			t.Errorf("%s asked for through %q, want %q", name, got, want)
		}
	}
}

// TestOpenedAtIsTheOpenFile: a file that left its place while it was open is nobody's place, so the file that took the
// place is not taken for it.
func TestOpenedAtIsTheOpenFile(t *testing.T) {
	path, other := filepath.Join(t.TempDir(), "agent.yaml"), filepath.Join(t.TempDir(), "other.yaml")
	if err := errors.Join(os.WriteFile(path, nil, 0o600), os.WriteFile(other, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if got := openedAt(f, path); filepath.Base(got) != "agent.yaml" {
		t.Fatalf("openedAt = %q", got)
	}
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	if got := openedAt(f, path); got != "" {
		t.Errorf("openedAt = %q for a file that was replaced", got)
	}
}

type refusingSource struct{}

func (refusingSource) Resolve(string) (string, []byte, error) {
	return "", nil, &RefusedProfile{Why: "it is for another contract", Fix: "ask for your own"}
}

// TestRefusedProfileSaysWhy: a source that holds a profile and does not serve it is quoted, and no later source is
// asked in its place.
func TestRefusedProfileSaysWhy(t *testing.T) {
	_, ds, err := LoadBytes("c.yaml", []byte(askingContract), (&ProfileChain{}).WithDir(refusingSource{}).WithDir(mapSource{"part": "fs:\n  write: [/a]\n"}))
	var refused *RefusedProfile
	if !errors.Is(err, ErrProfileNotFound) || !errors.As(err, &refused) {
		t.Fatalf("err = %v", err)
	}
	if len(ds) != 1 || ds[0].Code != CodeExtendsNotFound || ds[0].Line != 3 || ds[0].Fix != "ask for your own" ||
		!strings.Contains(ds[0].Message, `profile "part" refused: it is for another contract`) {
		t.Errorf("diagnostics: %s", render(ds))
	}
}
