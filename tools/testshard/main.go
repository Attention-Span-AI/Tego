// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

// Command testshard runs a long package's test binary as several processes side by side. go test runs the packages of one
// call side by side and the tests of one package one after another, so the longest package decides how long the call
// takes: internal/cli needed 14 to 17 minutes of a unit pass of 20. go test starts each test binary through it:
//
//	go test -count=1 -exec "$PWD/bin/testshard -table $PWD/test/shards.txt" ./...
//
// A package the table does not name runs as it would without this program. A package it names has its tests dealt out in
// as many parts, every n-th test to the same one, and each part is a process of its own with its own environment and
// working directory, so tests that change either stay safe. One part runs at any time; another starts only while the machine
// has a place for it: -extra places (a fourth of the processors), shared by everything of this user that runs under this
// program, so two test steps side by side do not take the machine twice.
//
// The output is each part's, whole, one part after another, so go test -json reads it as one binary's. The run fails when a
// part fails. The tests a call chooses by name (-run, -skip) are split like all of them; a call that chooses subtests, lists, measures
// or fuzzes, or writes one file for the binary (a profile, go test's own test log) is not.
//
// -tmp names the folder the tests make their temporary files in (their TMPDIR and GOTMPDIR), while go test's own build work, several GB,
// stays where the caller's TMPDIR points. A folder in memory suits the tests: they write little and ask for every write to reach the
// disk, and on a disk each of those makes every other program on it wait.
//
// Usage: testshard -table FILE [-tmp DIR] [-extra N] [-slots DIR] BINARY [TEST FLAGS]   (go test adds BINARY and the flags)
// Table: one "<package folder> <parts> # <measured time>" per line; blank lines and lines that start with # are comments.
// Exit: the first failed part's status (128 and the signal's number when a signal ended it), 0 when every part passed; 2 on a
// usage error; 127 when the binary cannot be started or does not list its tests.
//
// Imports: the standard library, golang.org/x/sys/unix.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, say io.Writer) int {
	flags := flag.NewFlagSet("testshard", flag.ContinueOnError)
	flags.SetOutput(say)
	table := flags.String("table", "", "the file that names the packages to split")
	tmp := flags.String("tmp", "", "the folder for the tests' temporary files (default: the caller's TMPDIR)")
	extra := flags.Int("extra", runtime.NumCPU()/4, "how many parts may run beside the first ones, over every testshard of this user")
	slots := flags.String("slots", slotsDir(), "the folder that counts them")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	argv := flags.Args()
	if *table == "" || len(argv) == 0 {
		fmt.Fprintln(say, "usage: testshard -table FILE [-tmp DIR] [-extra N] [-slots DIR] BINARY [TEST FLAGS]")
		return 2
	}
	if *tmp != "" {
		if !filepath.IsAbs(*tmp) {
			fmt.Fprintf(say, "testshard: -tmp %s: a test binary starts in its package's folder, so the path must be absolute\n", *tmp)
			return 2
		}
		for _, name := range []string{"TMPDIR", "GOTMPDIR"} { // t.TempDir uses the second when it is set (go 1.26)
			if err := os.Setenv(name, *tmp); err != nil {
				fmt.Fprintf(say, "testshard: %v\n", err)
				return 2
			}
		}
	}
	parts, err := partsOf(*table)
	if err != nil {
		fmt.Fprintf(say, "testshard: %v\n", err)
		return 2
	}
	only, skip, one := choice(argv[1:])
	if parts < 2 || *extra < 1 || one {
		return whole(argv, say)
	}
	names, err := testNames(argv[0], only, skip)
	if err != nil {
		fmt.Fprintf(say, "testshard: list the tests of %s: %v\n", argv[0], err)
		return 127
	}
	if len(names) < 2*parts {
		return whole(argv, say)
	}
	return split(argv, deal(names, parts), &places{dir: *slots, n: *extra}, out, say)
}

// slotsDir is one folder for every testshard of this user, whatever TMPDIR its caller has: the user's runtime folder.
func slotsDir() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "tego-testshard")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("tego-testshard-%d", os.Getuid()))
}

// whole is the binary as go test would have run it: this process becomes it.
func whole(argv []string, say io.Writer) int {
	path, err := exec.LookPath(argv[0])
	if err == nil {
		err = unix.Exec(path, argv, os.Environ())
	}
	fmt.Fprintf(say, "testshard: %v\n", err)
	return 127
}

// partsOf is how many parts the table gives the package in the working directory, which is where go test starts a test
// binary; 0 when it names none. The table's folders are relative to the module's root, the nearest folder above with a go.mod.
func partsOf(table string) (int, error) {
	dir, err := os.Getwd()
	if err != nil {
		return 0, err
	}
	root := dir
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		up := filepath.Dir(root)
		if up == root {
			return 0, fmt.Errorf("%s is in no module", dir)
		}
		root = up
	}
	pkg, err := filepath.Rel(root, dir)
	if err != nil {
		return 0, err
	}
	text, err := os.ReadFile(table)
	if err != nil {
		return 0, err
	}
	parts, n := 0, 0
	for line := range strings.Lines(string(text)) {
		n++
		entry, why, _ := strings.Cut(line, "#")
		f := strings.Fields(entry)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 || strings.TrimSpace(why) == "" {
			return 0, fmt.Errorf(`%s:%d: want "<package folder> <parts> # <measured time>"`, table, n)
		}
		k, err := strconv.Atoi(f[1])
		if err != nil || k < 2 {
			return 0, fmt.Errorf("%s:%d: %q is not a number of parts", table, n, f[1])
		}
		if f[0] == pkg {
			parts = k
		}
	}
	return parts, nil
}

// choice is what the flags choose: the names of -test.run and -test.skip, nil when they are not given, and whether the binary must run as
// one process: the call names subtests, or it lists, measures or fuzzes, or names one file that several processes would write over.
func choice(args []string) (only, skip *regexp.Regexp, one bool) {
	names := func(pattern string) *regexp.Regexp {
		re, err := regexp.Compile(pattern)
		if err != nil || strings.Contains(pattern, "/") {
			one = true // subtests, or a pattern the binary itself is to refuse
		}
		return re
	}
	for _, a := range args {
		name, value, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		switch name {
		case "test.run":
			only = names(value)
		case "test.skip":
			skip = names(value)
		case "test.list", "test.bench", "test.fuzz", "test.testlogfile", "test.coverprofile", "test.gocoverdir", "test.cpuprofile",
			"test.memprofile", "test.blockprofile", "test.mutexprofile", "test.trace":
			one = true
		}
	}
	return only, skip, one
}

var testName = regexp.MustCompile(`^(Test|Fuzz|Example)\w*$`)

// testNames are the tests, the fuzz targets (go test runs their seeds) and the examples of a test binary, as it lists them, that only
// chooses and skip does not.
func testNames(binary string, only, skip *regexp.Regexp) ([]string, error) {
	var out, errs bytes.Buffer
	list := exec.Command(binary, "-test.list=.")
	list.Stdout, list.Stderr = &out, &errs
	if err := list.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, bytes.TrimSpace(errs.Bytes()))
	}
	var names []string
	for line := range strings.Lines(out.String()) {
		name := strings.TrimSpace(line)
		if testName.MatchString(name) && (only == nil || only.MatchString(name)) && (skip == nil || !skip.MatchString(name)) {
			names = append(names, name)
		}
	}
	return names, nil
}

// deal gives every n-th name to the same part: tests of one file often take alike long, and so land in different parts.
func deal(names []string, parts int) [][]string {
	dealt := make([][]string, parts)
	for i, name := range names {
		dealt[i%parts] = append(dealt[i%parts], name)
	}
	return dealt
}

// part is one process: the tests it runs and what came of it.
type part struct {
	names []string
	out   bytes.Buffer
	code  int
	took  time.Duration
}

// split runs the parts, the first at once and another whenever it has a place, and prints each one's whole output.
func split(argv []string, dealt [][]string, room *places, out, say io.Writer) int {
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT)
	run := &running{}
	go func() {
		for s := range signals {
			run.signal(s)
		}
	}()

	parts := make([]*part, len(dealt))
	queue := make(chan *part, len(dealt))
	for i, names := range dealt {
		parts[i] = &part{names: names}
		queue <- parts[i]
	}
	close(queue)
	var workers sync.WaitGroup
	workers.Go(func() {
		for p := range queue {
			p.run(argv, run)
		}
	})
	for len(queue) > 0 {
		free := room.take()
		if free == nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		workers.Go(func() {
			defer free()
			if p, ok := <-queue; ok {
				p.run(argv, run)
			}
		})
	}
	workers.Wait()

	code, times := 0, make([]string, len(parts))
	for i, p := range parts {
		_, _ = p.out.WriteTo(out)
		times[i] = p.took.Round(time.Second).String()
		if code == 0 {
			code = p.code
		}
	}
	fmt.Fprintf(out, "testshard: %d parts: %s\n", len(parts), strings.Join(times, ", "))
	return code
}

func (p *part) run(argv []string, run *running) {
	args := slices.Concat(argv[1:], []string{"-test.run=^(" + strings.Join(p.names, "|") + ")$"}) // the last -test.run counts
	cmd := exec.Command(argv[0], args...)
	cmd.Stdout, cmd.Stderr = &p.out, &p.out
	// go test ends this process with SIGKILL when its own time is over; the parts end with it. The parent death signal is
	// about the thread that started the process, so the thread stays.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	start := time.Now()
	err := run.start(cmd)
	if err == nil {
		err = cmd.Wait()
		run.ended(cmd)
	}
	p.took = time.Since(start)
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		p.code = exit.ExitCode()
	case errors.As(err, &exit):
		p.code = 128 + int(exit.Sys().(syscall.WaitStatus).Signal())
		fmt.Fprintf(&p.out, "testshard: a part ended by %v\n", exit)
	default:
		p.code = 127
		fmt.Fprintf(&p.out, "testshard: %v\n", err)
	}
}

// running are the parts' processes, for the signals this process is sent.
type running struct {
	mu   sync.Mutex
	cmds map[*exec.Cmd]bool
	last os.Signal // sent already: a part that starts after it gets it too
}

func (r *running) start(cmd *exec.Cmd) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	if r.cmds == nil {
		r.cmds = map[*exec.Cmd]bool{}
	}
	r.cmds[cmd] = true
	if r.last != nil {
		_ = cmd.Process.Signal(r.last)
	}
	return nil
}

func (r *running) ended(cmd *exec.Cmd) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cmds, cmd)
}

func (r *running) signal(s os.Signal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = s
	for cmd := range r.cmds {
		_ = cmd.Process.Signal(s) // it has ended when this fails
	}
}

// places are the parts that may run beside the first ones: n files, each held by a lock while its part runs, which the
// kernel gives back when the holder ends in any way.
type places struct {
	dir string
	n   int
}

// take is a free place's way back, nil when none is free.
func (r *places) take() (free func()) {
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return nil
	}
	for i := range r.n {
		f, err := os.OpenFile(filepath.Join(r.dir, strconv.Itoa(i)), os.O_CREATE|os.O_RDWR|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return nil
		}
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			return func() { _ = f.Close() }
		}
		_ = f.Close()
	}
	return nil
}
