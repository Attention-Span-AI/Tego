// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"reflect"
	"slices"
	"testing"
)

// TestEntries: every list an edit may change is listed in file order with the entries the file spells; a list the file
// lacks is absent, a non-string entry is not offered, and text that is not a mapping is an error.
func TestEntries(t *testing.T) {
	got, err := Entries([]byte(editBase))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"./out/"}; !reflect.DeepEqual(got["fs.write"], want) {
		t.Errorf("fs.write = %q, want %q", got["fs.write"], want)
	}
	if want := []string{"api.example.com:443"}; !reflect.DeepEqual(got["net.allow"], want) {
		t.Errorf("net.allow = %q, want %q", got["net.allow"], want)
	}
	for k := range got {
		if !slices.Contains(EditKeys(), k) {
			t.Errorf("Entries lists %q, not a key an edit may change", k)
		}
	}
	got, err = Entries([]byte("version: 0\nexec:\n  allow: [git, 12, \"ls\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"git", "ls"}; !reflect.DeepEqual(got["exec.allow"], want) {
		t.Errorf("exec.allow = %q, want %q (a number is no entry a form can name)", got["exec.allow"], want)
	}
	if _, ok := got["fs.write"]; ok {
		t.Error("an absent list is listed")
	}
	if _, err := Entries([]byte("- a list\n")); err == nil {
		t.Error("a YAML list is not an error")
	}
}

// TestNetAdded: the entries a change adds to net.allow or net.ask, in order; a removal and another list's entry are not.
func TestNetAdded(t *testing.T) {
	changes := []Change{
		{Remove: true, Key: "net.allow", Entry: "old.example.com:443"},
		{Key: "net.ask", Entry: "ask.example.com:443"},
		{Key: "fs.write", Entry: "./out/"},
		{Key: "net.allow", Entry: "api.example.com:443"},
		{Remove: true, Key: "net.ask", Entry: "ask.example.com:443"},
	}
	if got, want := NetAdded(changes), []string{"ask.example.com:443", "api.example.com:443"}; !slices.Equal(got, want) {
		t.Errorf("NetAdded = %q, want %q", got, want)
	}
	if got := NetAdded(nil); got != nil {
		t.Errorf("NetAdded(nil) = %q", got)
	}
}

// TestRunCommands: the contract's command and each MCP server's command are listed in file order; a command that is not
// a list of plain strings is left out; text that is not a mapping is an error.
func TestRunCommands(t *testing.T) {
	got, err := RunCommands([]byte("command: [git, status]\nmcp:\n  - name: a\n    command: [npx, -y, srv]\n  - name: b\n  - name: c\n    command: [{x: 1}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"git", "status"}, {"npx", "-y", "srv"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("commands = %q, want %q", got, want)
	}
	if got, _ := RunCommands([]byte("version: 0\n")); len(got) != 0 {
		t.Errorf("a contract with no command lists %q", got)
	}
	if _, err := RunCommands([]byte("- a list\n")); err == nil {
		t.Error("a YAML list is not an error")
	}
}
