// SPDX-License-Identifier: AGPL-3.0-only

package proc

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
)

// ErrStatus is a /proc/<pid>/status file this package could not read a field from. It is wrapped, never returned
// bare, so a caller can tell a malformed file from a vanished process (ErrGone).
var ErrStatus = errors.New("proc: malformed status file")

// Tracer reports a process that traces a thread of pid: the tracer's pid and the traced thread's id, or zeros when no
// thread of pid is traced. Every thread is read, since a tracer can hold one thread alone: strace without -f follows
// only the thread it started, and strace -p or gdb -p can name any thread. A thread that ends while it is read is not
// traced; pid itself gone is ErrGone.
func (f *FS) Tracer(pid int) (tracer, tid int, err error) {
	tids, err := f.Tasks(pid)
	if err != nil {
		return 0, 0, err
	}
	for _, t := range tids {
		b, err := f.read(pid, "task/"+strconv.Itoa(t)+"/status")
		if errors.Is(err, ErrGone) {
			continue
		}
		if err != nil {
			return 0, 0, err
		}
		n, err := ParseTracerPid(b)
		if err != nil {
			return 0, 0, fmt.Errorf("proc: pid %d task %d: %w", pid, t, err)
		}
		if n != 0 {
			return n, t, nil
		}
	}
	return 0, 0, nil
}

// ParseTracerPid returns the TracerPid field of a /proc/<pid>/status file: the pid of the process that traces the
// task, 0 when none does. A file without the field, or whose value is not a pid, is ErrStatus. Pure and total (fuzzed
// by FuzzParseTracerPid).
func ParseTracerPid(b []byte) (int, error) {
	const field = "TracerPid:"
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		value, ok := bytes.CutPrefix(line, []byte(field))
		if !ok {
			continue
		}
		n, err := strconv.Atoi(string(bytes.TrimSpace(value)))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("%w: TracerPid %q", ErrStatus, value)
		}
		return n, nil
	}
	return 0, fmt.Errorf("%w: no TracerPid line", ErrStatus)
}
