// SPDX-License-Identifier: AGPL-3.0-only

// Command testcap keeps what a failed test run would otherwise lose. It reads the stream `go test -json` writes on
// standard input and leaves, in the folder named by -dir:
//
//   - failures/: one file per failed or unfinished test, holding its whole output (a test that ran more than once has
//     one file per run), and one per package that did not end with its tests accounted for (a build failure, a
//     crash, a timeout or kill, or a failure no test explains), holding the package's output and the names of the
//     tests that had begun and not ended; failures/INDEX.txt names every file. Files are written as each package
//     ends, so a killed run keeps those of the packages before.
//   - timing.tsv: one row per test and per package with its result and seconds, and slowest.txt, the ten slowest
//     tests and packages. With -append, several streams share one timing.tsv, each row led by the stream's -label,
//     and slowest.txt is left to the reader of that table.
//
// It decides nothing: its exit status says whether it could read and write, never whether the tests passed; the
// status of `go test` is the caller's to keep (set -o pipefail, or ${PIPESTATUS[0]}). A stream cut off in the middle
// leaves the unfinished packages marked so. Lines that are not events are ignored.
//
// Usage: go test -json ... | go run ./tools/testcap -dir DIR [-label L] [-append]
// Exit: 0; 2 on a usage error or a file that could not be read or written.
//
// Imports: standard library only.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stderr))
}

// slowestShown is how many tests and packages slowest.txt lists of each.
const slowestShown = 10

func run(args []string, stdin io.Reader, stderr io.Writer) int {
	fs := flag.NewFlagSet("testcap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "folder for failures/, timing.tsv and slowest.txt (required)")
	label := fs.String("label", "", "name of this stream: prefixes its files and heads a column of timing.tsv")
	appendRows := fs.Bool("append", false, "add to timing.tsv and failures/INDEX.txt instead of replacing them (slowest.txt is then not written)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "testcap: usage: go test -json ... | testcap -dir DIR [-label L] [-append]")
		return 2
	}
	c, err := newCapture(*dir, *label, *appendRows)
	if err != nil {
		fmt.Fprintln(stderr, "testcap:", err)
		return 2
	}
	d := &driver{cap: c, pkgs: map[string]*pkg{}}
	if err := d.read(stdin); err != nil {
		fmt.Fprintln(stderr, "testcap:", err)
		return 2
	}
	if err := d.finish(stderr); err != nil {
		fmt.Fprintln(stderr, "testcap:", err)
		return 2
	}
	return 0
}

// driver groups the events of a stream by package and hands each package to the capture when it ends.
type driver struct {
	cap   *capture
	pkgs  map[string]*pkg // packages that have begun and not ended
	order []string        // their names, by first event
	cut   bool            // the stream's last line was cut off
	werr  error           // the first write error
}

func (d *driver) read(r io.Reader) error {
	cut, err := readStream(r, d.event)
	d.cut = cut
	if err != nil {
		return err
	}
	return d.werr
}

func (d *driver) event(ev *event) {
	if ev.Action == "build-output" {
		d.cap.builds[ev.ImportPath] += ev.Output
		return
	}
	if ev.Package == "" {
		return
	}
	p := d.pkgs[ev.Package]
	if p == nil {
		p = &pkg{name: ev.Package}
		d.pkgs[ev.Package] = p
		d.order = append(d.order, ev.Package)
	}
	switch ev.Action {
	case "output", "run", resPass, resFail, resSkip:
	default:
		return
	}
	if ev.Test != "" || ev.Action == "output" {
		p.events = append(p.events, *ev)
		return
	}
	p.result, p.elapsed, p.failedBuild = ev.Action, ev.Elapsed, ev.FailedBuild
	d.endPackage(p)
}

func (d *driver) endPackage(p *pkg) {
	delete(d.pkgs, p.name)
	if err := d.cap.addPackage(p); err != nil && d.werr == nil {
		d.werr = err
	}
}

// finish ends the stream: packages that never ended are marked so, and slowest.txt is written. It returns the first
// write error.
func (d *driver) finish(stderr io.Writer) error {
	var lost []string
	for _, name := range d.order {
		if p := d.pkgs[name]; p != nil {
			lost = append(lost, name)
			d.endPackage(p)
		}
	}
	if len(lost) > 0 || d.cut {
		fmt.Fprintf(stderr, "testcap: the stream ended in the middle (a cut-off run): %s marked unfinished\n", describe(lost))
	}
	if err := d.cap.finish(slowestShown); err != nil && d.werr == nil {
		d.werr = err
	}
	return d.werr
}

func describe(pkgs []string) string {
	if len(pkgs) == 0 {
		return "no package"
	}
	return strings.Join(pkgs, ", ")
}
