// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"io"
	"strings"
	"sync"
)

// outputWriter keeps the first failed command-output write. Some branches report a
// result with fmt instead of returning its error; mainWith must still refuse success
// when that result never reached the caller. Existing nonzero exit codes are retained.
type outputWriter struct {
	mu  sync.Mutex
	dst io.Writer
	err error
}

func (w *outputWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.dst.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

func (w *outputWriter) failure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// shellQuote keeps a suggested command's argument literal in a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// outputOf is w as a command's checked output: w itself when it already is one, else a new one over w. A command
// re-entered inside a user scope is handed its parent's, and a second wrapper over it would hide the process's real
// standard error from everything that asks whether it is a terminal, how wide it is, or whether the run's closing
// lines may take their terminal form (quietRun): a run started from a shell outside the user manager's cgroup, every ssh
// session's shell, said nothing a terminal's person was meant to see.
func outputOf(w io.Writer) *outputWriter {
	if ow, ok := w.(*outputWriter); ok {
		return ow
	}
	return &outputWriter{dst: w}
}
