// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRunStartRootOnlyPlaces: run_start.root_only_places (ADR 0174 D16) is an optional field: a line without it is
// valid as before, the writer's form is valid, a malformed item is refused [root-only-places], and the members a
// reader finds are named as the record README says.
func TestRunStartRootOnlyPlaces(t *testing.T) {
	ok := RootOnlyPlace{Path: "/run/credentials/systemd-journald.service/sysroot/nix/.ro-store", Dir: "/run/credentials/systemd-journald.service",
		Mode: "0500", Mount: "/run/credentials/systemd-journald.service", FSType: "tmpfs"}
	if err := (&RunStartPayload{RecordMinor: Minor, RootOnlyPlaces: []RootOnlyPlace{ok}}).ValidateFields(); err != nil {
		t.Fatalf("a valid field: %v", err)
	}
	bad := func(edit func(*RootOnlyPlace)) RootOnlyPlace { r := ok; edit(&r); return r }
	many := make([]RootOnlyPlace, MaxRootOnlyPlaces+1)
	for i := range many {
		many[i] = ok
	}
	for name, items := range map[string][]RootOnlyPlace{
		"relative path":         {bad(func(r *RootOnlyPlace) { r.Path = "run/x" })},
		"folder not above path": {bad(func(r *RootOnlyPlace) { r.Dir = "/run/keys" })},
		"a prefix, not a folder": {bad(func(r *RootOnlyPlace) {
			r.Dir, r.Path = "/run/cred", "/run/credentials/x"
		})},
		"mode not octal":    {bad(func(r *RootOnlyPlace) { r.Mode = "0900" })},
		"mode too short":    {bad(func(r *RootOnlyPlace) { r.Mode = "500" })},
		"relative mount":    {bad(func(r *RootOnlyPlace) { r.Mount = "run" })},
		"control character": {bad(func(r *RootOnlyPlace) { r.Path = r.Dir + "/\x1b[2J" })},
		"too many":          many,
	} {
		err := (&RunStartPayload{RecordMinor: Minor, RootOnlyPlaces: items}).ValidateFields()
		if FieldCode(err) != "root-only-places" {
			t.Errorf("%s: %v, want [root-only-places]", name, err)
		}
	}
	b, err := json.Marshal(RunStartPayload{RecordMinor: Minor, RootOnlyPlaces: []RootOnlyPlace{ok}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"root_only_places":[{"path":"/run/credentials/`, `"dir":"/run/credentials/systemd-journald.service"`, `"mode":"0500"`, `"fs_type":"tmpfs"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("the line %s lacks %s", b, key)
		}
	}
}

// TestRunStartPackages: run_start.packages (ADR 0174 D12) is optional, valid as the writer makes it, a malformed item
// is refused [packages], and the members are named as the record README says.
func TestRunStartPackages(t *testing.T) {
	ok := PackageUse{Entry: "package:gcc", Name: "gcc", Resolved: "/nix/store/2kc8y3acq22x2s36q52haxkagvvkj8ag-gcc-wrapper-16.2.0/bin/gcc",
		Packages: []PackageSource{{Dir: "/nix/store/vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0", Via: "orig-cc"}}, Files: 25,
		FilesSHA256: strings.Repeat("0f", 32), NotGranted: []PackageLeftOut{{Path: "/nix/store/vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0/libexec/x.so", Why: "a shared object"}}}
	if err := (&RunStartPayload{RecordMinor: Minor, Packages: []PackageUse{ok}}).ValidateFields(); err != nil {
		t.Fatalf("a valid field: %v", err)
	}
	bad := func(edit func(*PackageUse)) PackageUse { u := ok; edit(&u); return u }
	for name, u := range map[string]PackageUse{
		"entry and name differ": bad(func(u *PackageUse) { u.Name = "ld" }),
		"a path as the name":    bad(func(u *PackageUse) { u.Entry, u.Name = "package:a/b", "a/b" }),
		"relative resolved":     bad(func(u *PackageUse) { u.Resolved = "bin/gcc" }),
		"no package":            bad(func(u *PackageUse) { u.Packages = nil }),
		"unknown via":           bad(func(u *PackageUse) { u.Packages = []PackageSource{{Dir: "/nix/store/x", Via: "propagated"}} }),
		"negative count":        bad(func(u *PackageUse) { u.Files = -1 }),
		"upper-case digest":     bad(func(u *PackageUse) { u.FilesSHA256 = strings.Repeat("0F", 32) }),
		"short digest":          bad(func(u *PackageUse) { u.FilesSHA256 = "00" }),
		"reason with control":   bad(func(u *PackageUse) { u.NotGranted = []PackageLeftOut{{Path: "/nix/store/x", Why: "\x1b[2J"}} }),
	} {
		if err := (&RunStartPayload{RecordMinor: Minor, Packages: []PackageUse{u}}).ValidateFields(); FieldCode(err) != "packages" {
			t.Errorf("%s: %v, want [packages]", name, err)
		}
	}
	b, err := json.Marshal(RunStartPayload{RecordMinor: Minor, Packages: []PackageUse{ok}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"packages":[{"entry":"package:gcc","name":"gcc","resolved":`, `"packages":[{"dir":`, `"via":"orig-cc"`, `"files":25`, `"files_sha256":"0f0f`, `"not_granted":[{"path":`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("the line %s lacks %s", b, key)
		}
	}
}

// TestRootOnlyPlaceOwnerUID: root_only_places[].owner_uid (ADR 0174 D16's amendment, record revision 43) is another
// user's uid on a folder no group or other bit reaches: the writer's form validates, the member is refused below the
// revision [below-minor], and a root's uid, the no-owner sentinel, a group beside it and a mode that lets a group or
// others in are refused [root-only-places]; a line without it reads as before.
func TestRootOnlyPlaceOwnerUID(t *testing.T) {
	alice, root, nobody, gid := uint32(1001), uint32(0), uint32(0xffffffff), uint32(996)
	ok := RootOnlyPlace{Path: "/run/user/1001/sysroot/nix/.ro-store", Dir: "/run/user/1001", Mode: "0700", Mount: "/run/user/1001", FSType: "tmpfs", OwnerUID: &alice}
	if err := (&RunStartPayload{RecordMinor: Minor, RootOnlyPlaces: []RootOnlyPlace{ok}}).ValidateFields(); err != nil {
		t.Fatalf("a valid owner_uid: %v", err)
	}
	with := func(edit func(*RootOnlyPlace)) RootOnlyPlace { r := ok; edit(&r); return r }
	for name, tc := range map[string]struct {
		minor int
		place RootOnlyPlace
		code  string
	}{
		"below the revision":   {Minor - 1, ok, "below-minor"},
		"root's uid":           {Minor, with(func(r *RootOnlyPlace) { r.OwnerUID = &root }), "root-only-places"},
		"the no-owner uid":     {Minor, with(func(r *RootOnlyPlace) { r.OwnerUID = &nobody }), "root-only-places"},
		"a group beside it":    {Minor, with(func(r *RootOnlyPlace) { r.GID = &gid }), "root-only-places"},
		"a group may search":   {Minor, with(func(r *RootOnlyPlace) { r.Mode = "0750" }), "root-only-places"},
		"others may search":    {Minor, with(func(r *RootOnlyPlace) { r.Mode = "0701" }), "root-only-places"},
		"the group may read":   {Minor, with(func(r *RootOnlyPlace) { r.Mode = "0740" }), "root-only-places"},
		"no mount":             {Minor, with(func(r *RootOnlyPlace) { r.Mount = "" }), "root-only-places"},
		"a mount above it":     {Minor, with(func(r *RootOnlyPlace) { r.Mount = "/run/user" }), "root-only-places"},
		"a disk type":          {Minor, with(func(r *RootOnlyPlace) { r.FSType = "ext4" }), "root-only-places"},
		"no type":              {Minor, with(func(r *RootOnlyPlace) { r.FSType = "" }), "root-only-places"},
		"a ramfs row is fine":  {Minor, with(func(r *RootOnlyPlace) { r.FSType = "ramfs" }), ""},
		"the setgid bit alone": {Minor, with(func(r *RootOnlyPlace) { r.Mode = "2700" }), ""},
	} {
		err := (&RunStartPayload{RecordMinor: tc.minor, RootOnlyPlaces: []RootOnlyPlace{tc.place}}).ValidateFields()
		if FieldCode(err) != tc.code {
			t.Errorf("%s: %v, want [%s]", name, err, tc.code)
		}
	}
	// Without the member, a root-owned item is read at every revision as before.
	plain := with(func(r *RootOnlyPlace) { r.OwnerUID = nil })
	if err := (&RunStartPayload{RecordMinor: Minor - 1, RootOnlyPlaces: []RootOnlyPlace{plain}}).ValidateFields(); err != nil {
		t.Errorf("an item without owner_uid below the revision: %v", err)
	}
	b, err := json.Marshal(RunStartPayload{RecordMinor: Minor, RootOnlyPlaces: []RootOnlyPlace{ok, plain}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(b), `"owner_uid"`); got != 1 || !strings.Contains(string(b), `"fs_type":"tmpfs","owner_uid":1001}`) {
		t.Errorf("the line %s holds owner_uid %d times, want once, on the other user's item only", b, got)
	}
}
