// SPDX-License-Identifier: AGPL-3.0-only

package proc

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// statusText is a /proc/<pid>/status file as Linux 6.x and 7.0 write it, cut after the fields this package reads.
func statusText(tracer string) string {
	return "Name:\ttego\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t100\nNgid:\t0\nPid:\t100\nPPid:\t1\n" +
		"TracerPid:\t" + tracer + "\nUid:\t0\t0\t0\t0\n"
}

// fakeTasks writes /proc/<pid>/task/<tid>/status for each tid of tracers (the TracerPid text it gets); a tid whose
// text is "" gets a task directory without a status file, a thread that ended between the listing and the read.
func fakeTasks(t *testing.T, pid int, tracers map[int]string) *FS {
	t.Helper()
	root := t.TempDir()
	for tid, tracer := range tracers {
		dir := filepath.Join(root, strconv.Itoa(pid), "task", strconv.Itoa(tid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if tracer == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(statusText(tracer)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return NewAt(root)
}

// TestTracerReadsEveryThread: a tracer that holds one thread alone (strace without -f holds only the thread it
// started; strace -p and gdb -p can name any) is found whichever thread it is, and a thread that ended while the
// threads were read is not counted as traced.
func TestTracerReadsEveryThread(t *testing.T) {
	for _, c := range []struct {
		name            string
		tasks           map[int]string
		tracer, tracing int
	}{
		{"no thread traced", map[int]string{100: "0", 101: "0", 102: "0"}, 0, 0},
		{"the leader traced", map[int]string{100: "4242", 101: "0"}, 4242, 100},
		{"one later thread traced", map[int]string{100: "0", 101: "0", 102: "4242"}, 4242, 102},
		{"a thread gone before its read", map[int]string{100: "0", 101: ""}, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			tracer, tid, err := fakeTasks(t, 100, c.tasks).Tracer(100)
			if err != nil || tracer != c.tracer || tid != c.tracing {
				t.Fatalf("Tracer = %d, %d, %v; want %d, %d, nil", tracer, tid, err, c.tracer, c.tracing)
			}
		})
	}
}

func TestTracerOfAProcessGoneIsErrGone(t *testing.T) {
	if _, _, err := fakeTasks(t, 100, map[int]string{100: "0"}).Tracer(7); !errors.Is(err, ErrGone) {
		t.Fatalf("Tracer(7) = %v, want ErrGone", err)
	}
}

// TestTracerOfAMalformedStatusFails: a status file whose TracerPid cannot be read does not read as "not traced".
func TestTracerOfAMalformedStatusFails(t *testing.T) {
	_, _, err := fakeTasks(t, 100, map[int]string{100: "0", 101: "x"}).Tracer(100)
	if !errors.Is(err, ErrStatus) {
		t.Fatalf("Tracer = %v, want ErrStatus", err)
	}
}

// TestTracerOfThisTestIsNone reads the real /proc: go test does not trace its test binary.
func TestTracerOfThisTestIsNone(t *testing.T) {
	tracer, tid, err := New().Tracer(os.Getpid())
	if err != nil || tracer != 0 || tid != 0 {
		t.Fatalf("Tracer(self) = %d, %d, %v; want 0, 0, nil", tracer, tid, err)
	}
}

func TestParseTracerPid(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		ok   bool
	}{
		{statusText("0"), 0, true},
		{statusText("4242"), 4242, true},
		{"TracerPid:\t17", 17, true},
		{statusText("-1"), 0, false},
		{statusText(""), 0, false},
		{"Name:\ttego\nPid:\t1\n", 0, false},
		{"", 0, false},
	} {
		got, err := ParseTracerPid([]byte(c.in))
		if c.ok && (err != nil || got != c.want) {
			t.Errorf("ParseTracerPid(%q) = %d, %v; want %d", c.in, got, err, c.want)
		}
		if !c.ok && !errors.Is(err, ErrStatus) {
			t.Errorf("ParseTracerPid(%q) = %d, %v; want ErrStatus", c.in, got, err)
		}
	}
}

// FuzzParseTracerPid: a pid read is never negative, and is the value of the file's first TracerPid line; every error
// is ErrStatus.
func FuzzParseTracerPid(f *testing.F) {
	f.Add(statusText("0"))
	f.Add(statusText("4242"))
	f.Add("TracerPid:")
	f.Add("TracerPid:\t99999999999999999999\n")
	f.Fuzz(func(t *testing.T, in string) {
		n, err := ParseTracerPid([]byte(in))
		if err != nil {
			if !errors.Is(err, ErrStatus) {
				t.Fatalf("ParseTracerPid(%q) = %v, which is not ErrStatus", in, err)
			}
			return
		}
		if n < 0 {
			t.Fatalf("ParseTracerPid(%q) = %d, a negative pid", in, n)
		}
		var first string
		for line := range strings.SplitSeq(in, "\n") {
			if v, ok := strings.CutPrefix(line, "TracerPid:"); ok {
				first = strings.TrimSpace(v)
				break
			}
		}
		if got, err := strconv.Atoi(first); err != nil || got != n {
			t.Fatalf("ParseTracerPid(%q) = %d, but its first TracerPid line holds %q", in, n, first)
		}
	})
}
