// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path"
	"path/filepath"
	"slices"
)

// ResolveExecName is the file a bare program name reaches on dirs, as compile resolves an exec.allow name: the first
// directory, in order, that holds a regular file of that name with an execute bit (execvp's rule). `tego rules learn`
// asks it with the PATH a run's start line recorded, to know whether a name reaches the very file the run started.
//
// An element that is empty or not absolute ends the search with no answer. Compile reads such an element as the current
// directory, which is the project's, so a name found after one binds to whatever the project holds at each compile:
// learn never proposes a name that way. A name found before such an element is unaffected.
func ResolveExecName(name string, dirs []string) (string, bool) {
	if name == "" || filepath.Base(name) != name {
		return "", false
	}
	for _, d := range dirs {
		if !filepath.IsAbs(d) {
			return "", false
		}
		cand := filepath.Join(d, name)
		fi, err := os.Stat(cand)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			continue
		}
		return cand, true
	}
	return "", false
}

// ExecKind is the kind compile gives a program name when it is a general interpreter or a multi-call program (ADR 0174
// D3, condition 3): "shell" for bash, "python" for python3, "node" for node and so on, "" for any other. A wrapper's
// derived interpreter is granted only when exec.allow names a program of its kind by name, so `tego rules learn` adds the
// name when it writes a wrapped tool as a name. A leading dot and a trailing -wrapped are taken off first, as compile does.
func ExecKind(name string) string { return wrapperKind(name) }

// CommandKind is the kind of the program a command names, as ExecKind's, with a version a distribution puts after a
// dash (node-20) dropped too: what the supervisor recognises a start by, never what a contract grants.
func CommandKind(name string) string {
	kind, _ := commandKind(name)
	return kind
}

// SourceFile reports whether a word of a command ends like the source file of an interpreter (server.py, index.mjs).
func SourceFile(word string) bool { return slices.Contains(scriptExt, path.Ext(word)) }
