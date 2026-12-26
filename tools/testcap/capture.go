// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// capture writes what a run leaves behind in dir: failures/ (one file per failed or unfinished test and per failed or
// unfinished package, with INDEX.txt naming them), timing.tsv (one row per test and per package) and slowest.txt.
// Each package's files are written when the package ends, so a run that is killed keeps those of the packages before.
type capture struct {
	dir     string
	joined  bool   // the table is shared with other streams (-append)
	label   string // a prefix for the files and a first column of the table, for runs that share a dir
	timing  *bufio.Writer
	tfile   *os.File
	index   *os.File
	rows    []row
	written map[string]bool
	builds  map[string]string // import path of a build that printed something -> what it printed
}

type row struct {
	pkg, test, result string
	seconds           float64
	known             bool // false for a test or package that never ended
}

func newCapture(dir, label string, appendRows bool) (*capture, error) {
	if err := os.MkdirAll(filepath.Join(dir, "failures"), 0o755); err != nil {
		return nil, err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if appendRows {
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	}
	tf, err := os.OpenFile(filepath.Join(dir, "timing.tsv"), flags, 0o644)
	if err != nil {
		return nil, err
	}
	idx, err := os.OpenFile(filepath.Join(dir, "failures", "INDEX.txt"), flags, 0o644)
	if err != nil {
		_ = tf.Close() // nothing was written to it
		return nil, err
	}
	c := &capture{dir: dir, joined: appendRows, label: label, tfile: tf, index: idx, timing: bufio.NewWriter(tf), written: map[string]bool{}, builds: map[string]string{}}
	if st, err := tf.Stat(); err == nil && st.Size() == 0 {
		head := ""
		if c.label != "" {
			head = "label\t"
		}
		fmt.Fprintf(c.timing, "%spackage\ttest\tresult\tseconds\n", head)
	}
	return c, nil
}

func (c *capture) labelCol(prefix string) string {
	if c.label == "" {
		return prefix
	}
	return c.label + "\t" + prefix
}

// addPackage records an ended (or, at the end of a cut stream, unfinished) package.
func (c *capture) addPackage(p *pkg) error {
	insts := p.instances()
	for _, in := range insts {
		c.addRow(row{p.name, in.name, in.result, in.elapsed, in.timed})
	}
	res := p.finished()
	var secs float64
	if p.elapsed != nil {
		secs = *p.elapsed
	}
	c.addRow(row{p.name, "-", res, secs, p.elapsed != nil})
	if err := c.timing.Flush(); err != nil {
		return err
	}
	var running []string
	for _, in := range insts {
		if in.result == resUnfinished {
			running = append(running, in.name)
		}
	}
	failedTests := 0
	for _, in := range insts {
		if in.result != resFail && in.result != resUnfinished {
			continue
		}
		failedTests++
		note := fmt.Sprintf("result: %s, %s", in.result, secondsText(in.elapsed, in.timed))
		if in.result == resUnfinished {
			note = "result: unfinished: the test binary ended while the test ran (a timeout, a crash, or a killed run)"
		}
		if err := c.writeFailure(p.name, in.name, in.result, note, p.outputOf(in)); err != nil {
			return err
		}
	}
	if res == resPass || res == resSkip {
		return nil
	}
	// A failed test's file holds its output; the package's whole output is written only where no test explains the
	// failure: a build that failed, a binary that timed out or ended with tests running, a package with no failed test.
	out := p.packageOutput()
	timedOut := strings.Contains(out, "panic: test timed out after ")
	if !timedOut && p.failedBuild == "" && len(running) == 0 && res != resUnfinished && failedTests > 0 {
		return nil
	}
	note := fmt.Sprintf("result: %s, %s", res, secondsText(secs, p.elapsed != nil))
	if len(running) > 0 {
		note += "\ntests that had begun and not ended (the package's own output below holds why): " + strings.Join(running, ", ")
	}
	if timedOut {
		note += "\nthe test binary timed out"
	}
	return c.writeFailure(p.name, "", res, note, c.buildOutput(p)+out)
}

func (c *capture) buildOutput(p *pkg) string {
	if p.failedBuild == "" {
		return ""
	}
	return c.builds[p.failedBuild]
}

func (c *capture) addRow(r row) {
	c.rows = append(c.rows, r)
	fmt.Fprintf(c.timing, "%s%s\t%s\t%s\t%s\n", c.labelCol(""), r.pkg, r.test, r.result, strings.TrimSuffix(secondsText(r.seconds, r.known), "s"))
}

// writeFailure writes the file of one failed or unfinished test (test non-empty) or package, and its line of INDEX.txt.
func (c *capture) writeFailure(pkgName, test, result, note, output string) error {
	dir := filepath.Join("failures", c.fileName(c.labelPrefix()+pkgName))
	name := "_package.txt"
	if test != "" {
		name = c.fileName(test) + ".txt"
	}
	rel := filepath.Join(dir, name)
	for n := 2; c.written[rel]; n++ { // a test that ran again (-count) keeps each run's file
		rel = filepath.Join(dir, fmt.Sprintf("%s.%d", strings.TrimSuffix(name, ".txt"), n)+".txt")
	}
	c.written[rel] = true
	if err := os.MkdirAll(filepath.Join(c.dir, dir), 0o755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "testcap: package %s\n", pkgName)
	if test != "" {
		fmt.Fprintf(&b, "testcap: test %s\n", test)
	}
	for _, l := range strings.Split(note, "\n") {
		fmt.Fprintf(&b, "testcap: %s\n", l)
	}
	b.WriteString("testcap: the output follows, as go test -json carried it\n")
	b.WriteString(output)
	if output != "" && !strings.HasSuffix(output, "\n") {
		b.WriteString("\n")
	}
	if err := os.WriteFile(filepath.Join(c.dir, rel), []byte(b.String()), 0o644); err != nil {
		return err
	}
	shown := test
	if shown == "" {
		shown = "-"
	}
	_, err := fmt.Fprintf(c.index, "%s%s\t%s\t%s\t%s\n", c.labelCol(""), result, pkgName, shown, rel)
	return err
}

func (c *capture) labelPrefix() string {
	if c.label == "" {
		return ""
	}
	return c.label + "."
}

// fileName makes s a file name: letters, digits, dot, dash and underscore stay, a slash becomes _, every other byte
// becomes _ too, and a name that lost such a byte or is long gets a hash of the original so two names never meet.
func (c *capture) fileName(s string) string {
	var b strings.Builder
	lost := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		case r == '/':
			b.WriteByte('_')
		default:
			b.WriteByte('_')
			lost = true
		}
	}
	name := b.String()
	if !lost && len(name) <= 120 {
		return name
	}
	if len(name) > 120 {
		name = name[:120]
	}
	h := fnv.New32a()
	h.Write([]byte(s))
	return fmt.Sprintf("%s~%08x", name, h.Sum32())
}

// finish writes slowest.txt and closes the files.
func (c *capture) finish(top int) error {
	err := c.timing.Flush()
	if e := c.tfile.Close(); err == nil {
		err = e
	}
	if e := c.index.Close(); err == nil {
		err = e
	}
	if c.joined { // this stream's ranking would replace the one of the streams before it: timing.tsv holds them all
		return err
	}
	if e := os.WriteFile(filepath.Join(c.dir, "slowest.txt"), []byte(c.slowest(top)), 0o644); err == nil {
		err = e
	}
	return err
}

// slowest lists the top slowest tests and the top slowest packages of the run.
func (c *capture) slowest(top int) string {
	var tests, pkgs []row
	for _, r := range c.rows {
		if !r.known {
			continue
		}
		if r.test == "-" {
			pkgs = append(pkgs, r)
		} else {
			tests = append(tests, r)
		}
	}
	var b strings.Builder
	list := func(title string, rows []row, show func(row) string) {
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].seconds > rows[j].seconds })
		n := len(rows)
		if n > top {
			rows = rows[:top]
		}
		fmt.Fprintf(&b, "%s (the %d slowest of %d)\n", title, len(rows), n)
		for _, r := range rows {
			fmt.Fprintf(&b, "  %9.3fs  %s\n", r.seconds, show(r))
		}
	}
	list("slowest tests", tests, func(r row) string { return r.pkg + " " + r.test + " (" + r.result + ")" })
	list("slowest packages", pkgs, func(r row) string { return r.pkg + " (" + r.result + ")" })
	return b.String()
}

// secondsText formats a duration, or "-s" for one the stream did not carry.
func secondsText(v float64, known bool) string {
	if !known {
		return "-s"
	}
	return fmt.Sprintf("%.3fs", v)
}
