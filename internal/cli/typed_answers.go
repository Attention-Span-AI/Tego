// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// lineAnswers reads a person's answers, one line each.
type lineAnswers struct {
	rd  *bufio.Reader
	tty *os.File // where they are typed; nil when they come from somewhere else (a pipe, a test)
}

// newLineAnswers reads the answers from in; from nil there are none.
func newLineAnswers(in io.Reader) *lineAnswers {
	if in == nil {
		in = strings.NewReader("")
	}
	a := &lineAnswers{rd: bufio.NewReader(in)}
	if f, ok := in.(*os.File); ok && isTerminalFile(f) {
		a.tty = f
	}
	return a
}

// dropTyped throws away what was typed before the question is on the screen: an Enter pressed while a command still
// looked around is no answer to what it then asks.
func (a *lineAnswers) dropTyped() {
	if a.tty == nil {
		return
	}
	_, _ = a.rd.Discard(a.rd.Buffered())
	_ = sys.FileDo(a.tty, func(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) })
}

// line is the next answer; an input that ended gives the rest of it and io.EOF.
func (a *lineAnswers) line() (string, error) { return a.rd.ReadString('\n') }

// askYesNo asks question and reads one line: Enter takes the default. An input that ends before an answer is a no.
func askYesNo(from *lineAnswers, out io.Writer, question string, def bool) (bool, error) {
	choices := "[y/N]"
	if def {
		choices = "[Y/n]"
	}
	from.dropTyped()
	fmt.Fprintf(out, "  ? %s %s ", record.Printable(question), choices)
	line, err := from.line()
	if err != nil && line == "" {
		fmt.Fprintln(out)
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "":
		return def, nil
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// askedYes prints question as it is and reports whether the answer is y or yes, in any case. An empty or unreadable
// answer is no.
func askedYes(in io.Reader, out io.Writer, question string) bool {
	from := newLineAnswers(in)
	from.dropTyped()
	fmt.Fprint(out, question)
	line, _ := from.line()
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}
