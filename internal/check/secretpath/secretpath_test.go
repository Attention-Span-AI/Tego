// SPDX-License-Identifier: AGPL-3.0-only

package secretpath

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func TestIs(t *testing.T) {
	for p, want := range map[string]bool{
		"/home/u/.ssh":                              true,
		"/home/u/.ssh/id_rsa":                       true,
		"/home/u/.ssh/id_rsa.pub":                   false,
		"/home/u/.ssh/known_hosts":                  false,
		"/home/u/.ssh/known_hosts.old":              false,
		"/home/u/.ssh/known_hosts2":                 true,
		"/home/u/.ssh/config":                       true,
		"/home/u/.ssh/authorized_keys":              true,
		"/home/u/.ssh/sub/known_hosts":              true,
		"/home/u/proj/known_hosts":                  false,
		"/home/u/.aws/credentials":                  true,
		"/home/u/proj/.env":                         true,
		"/home/u/proj/.env.local":                   true,
		"/home/u/proj/.envrc":                       false,
		"/home/u/proj/confidential/plan.md":         true,
		"/home/u/.config/gcloud/creds.db":           true,
		"/home/u/.config/gh/token":                  true,
		"/home/u/.config/token":                     false,
		"/home/u/.config/other":                     false,
		"/home/u/server.key":                        true,
		"/home/u/.codex/auth.json":                  true,
		"/etc/ssl/certs/Some_Root_CA.pem":           false,
		"/usr/lib/ssl/cert.pem":                     false,
		"/opt/python/certifi/cacert.pem":            false,
		"/home/u/proj/src/main.go":                  false,
		"/home/u/proj/docs/identity-and-secrets.md": false,
		"": false,
	} {
		if got := Is(p); got != want {
			t.Errorf("Is(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestNixOSCertificateBundlesAreNotSecrets: a curl on NixOS opens /etc/ssl/certs/ca-certificates.crt, which links to
// /etc/static/ssl/certs/ca-certificates.crt and then to the cacert package's ca-bundle.crt in the store. No name in
// that chain ends in a key extension and cert.pem is public by name, so none is a secret; a private key in the same
// folders still is one.
func TestNixOSCertificateBundlesAreNotSecrets(t *testing.T) {
	const store = "/nix/store/b6gvzjyb2pg0kjfwrjmg1vfhh54ad73z-nss-cacert-3.101"
	for p, want := range map[string]bool{
		"/etc/ssl/certs/ca-certificates.crt":          false,
		"/etc/static/ssl/certs/ca-certificates.crt":   false,
		store + "/etc/ssl/certs/ca-bundle.crt":        false,
		"/etc/static/ssl/certs/ca-bundle.crt":         false,
		store + "/etc/ssl/cert.pem":                   false,
		"/etc/static/ssl/private/server.key":          true,
		store + "/etc/ssl/trust-source/private/a.key": true,
	} {
		if got := Is(p); got != want {
			t.Errorf("Is(%q) = %v, want %v", p, got, want)
		}
	}
}

// A read of ~/.ssh/known_hosts is no secret read: the file holds public host keys and host names, and curl on some
// systems (libssh2) opens it on every start. A rule that guards the folder still refuses it (GuardRule): that is the
// run's rules, not a finding.
func TestKnownHostsIsNotASecret(t *testing.T) {
	for p, want := range map[string]bool{
		"/home/u/.ssh/known_hosts":         true,
		"/home/u/.ssh/known_hosts.old":     true,
		"/home/u/.ssh/known_hosts2":        false,
		"/home/u/.ssh/id_ed25519":          false,
		"/home/u/.ssh/sub/known_hosts":     false,
		"/home/u/known_hosts":              false,
		"/home/u/.ssh/../.ssh/known_hosts": true,
	} {
		if got := Public(p); got != want {
			t.Errorf("Public(%q) = %v, want %v", p, got, want)
		}
	}
	if Guards("fs.deny_read[/home/u/.ssh/]", "/home/u/.ssh/known_hosts") {
		t.Error("a rule guarding ~/.ssh makes known_hosts a secret")
	}
	if !Guards("fs.deny_read[/home/u/.ssh/]", "/home/u/.ssh/id_ed25519") {
		t.Error("a rule guarding ~/.ssh no longer guards the keys")
	}
	if Guards("fs.write[./src/]", "/home/u/.ssh/id_ed25519") {
		t.Error("a write rule guards a secret")
	}
}

// A rule that names known_hosts itself was written by the person for that file: it guards it. Only a rule that names
// a folder above it (or a pattern) leaves the public file out.
func TestARuleNamingKnownHostsGuardsIt(t *testing.T) {
	for _, tc := range []struct {
		rule, path string
		want       bool
	}{
		{"fs.deny_read[~/.ssh/known_hosts]", "/home/u/.ssh/known_hosts", true},
		{"fs.deny_read[/home/u/.ssh/known_hosts]", "/home/u/.ssh/known_hosts", true},
		{"fs.ask_read[~/.ssh/known_hosts.old]", "/home/u/.ssh/known_hosts.old", true},
		{"fs.deny_read[~/.ssh/known_hosts]", "/home/u/.ssh/known_hosts.old", false},
		{"fs.deny_read[~/.ssh/]", "/home/u/.ssh/known_hosts", false},
		{"fs.deny_read[~/.ssh/*]", "/home/u/.ssh/known_hosts", false},
		{"fs.write[~/.ssh/known_hosts]", "/home/u/.ssh/known_hosts", false},
	} {
		if got := Guards(tc.rule, tc.path); got != tc.want {
			t.Errorf("Guards(%q, %q) = %v, want %v", tc.rule, tc.path, got, tc.want)
		}
	}
}

func TestGuardRule(t *testing.T) {
	for rule, want := range map[string]bool{
		"fs.deny_read[/home/u/.ssh/]":         true,
		"fs.ask_read[/home/u/.config/telem/]": true,
		"fs.ask[./src/]":                      false,
		"fs.write[./src/]":                    false,
		"unmatched":                           false,
		"":                                    false,
	} {
		if got := GuardRule(rule); got != want {
			t.Errorf("GuardRule(%q) = %v, want %v", rule, got, want)
		}
	}
}

// TestReadOpen is what counts as a read: the receipt, the dashboard's verdict and tego learn ask the same question.
func TestReadOpen(t *testing.T) {
	const wronly, rdwr, creat, path = 0o1, 0o2, 0o100, 0o10000000
	for _, c := range []struct {
		name         string
		op, rule     string
		flags, errno int
		created      bool
		want         bool
	}{
		{"read-only", "open", "", 0, 0, false, true},
		{"read-write", "open", "", rdwr, 0, false, true},
		{"read-only with O_CLOEXEC", "open", "", 0o2000000, 0, false, true},
		{"create-or-open for reading and writing, not created", "open", "", rdwr | creat, 0, false, true},
		{"a path-only open (O_PATH): it names the file and reads nothing", "open", "", path, 0, false, false},
		{"a path-only open with O_CLOEXEC", "open", "", path | 0o2000000, 0, false, false},
		{"write-only", "open", "", wronly, 0, false, false},
		{"write-only create", "open", "", wronly | creat, 0, true, false},
		{"it made the file", "open", "", rdwr | creat, 0, true, false},
		{"failed", "open", "", 0, 2, false, false},
		{"unlink", "unlink", "", 0, 0, false, false},
		{"rename", "rename", "", 0, 0, false, false},
		// a listing of a deny_read folder at tier landlock: the kernel let it through, it read the folder's names and
		// no file's contents, with or without O_DIRECTORY (whose value differs between amd64 and arm64)
		{"a listing of a deny_read folder", "open", "fs.deny_read[/s/secret/]" + record.DirNamesSuffix, 0o2200000, 0, false, false},
		{"a read-only open of a deny_read folder", "open", "fs.deny_read[/s/secret/]" + record.DirNamesSuffix, 0, 0, false, false},
		{"a read under a deny_read rule that let it through", "open", "fs.deny_read[secrets/]" + " (unenforced: parent writable)", 0, 0, false, true},
	} {
		if got := ReadOpen(c.op, c.flags, c.errno != 0, c.created, record.NamesOnly(c.rule)); got != c.want {
			t.Errorf("%s: ReadOpen = %v, want %v", c.name, got, c.want)
		}
	}
}
