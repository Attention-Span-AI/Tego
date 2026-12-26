// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A check carries the notes and warnings the compile gave for the text, so a preview can say them: on a system whose core
// tools are one file, a name in exec.allow admits every program that file holds, and the compile says so.
func TestCheckCarriesTheCompilesNotes(t *testing.T) {
	root := t.TempDir()
	bin, project := filepath.Join(root, "bin"), filepath.Join(root, "project")
	for _, d := range []string{bin, project} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	one := filepath.Join(bin, "coreutils")
	if err := os.WriteFile(one, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cat", "head"} {
		if err := os.Link(one, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	m := config.Builtin()
	m.Home = root
	text := []byte("version: 0\nname: one-file\ncommand: [cat]\nexec:\n  allow: [cat]\n")
	r := compile(Request{Machine: m, Context: nextrun.Context{Contract: filepath.Join(project, "agent.yaml"), Cwd: project, Home: root, PATH: bin}, Text: text})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "exec-multicall") {
		t.Fatalf("the compile's note about a one-file program set is not carried: %q", r.Notes)
	}
}
