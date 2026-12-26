// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestAskedYes: only y or yes, in any case and with spaces around, is a yes; an empty or unreadable answer is a no.
func TestAskedYes(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"y\n", true}, {"Y\n", true}, {"yes\n", true}, {" YES \n", true}, {"yes", true},
		{"", false}, {"\n", false}, {"n\n", false}, {"no\n", false}, {"yep\n", false}, {"yes please\n", false},
	} {
		if got := askedYes(strings.NewReader(c.in), io.Discard, ""); got != c.want {
			t.Errorf("askedYes(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// typesWhenAsked is a terminal's screen on which the person answers a question once it is there.
type typesWhenAsked struct {
	t        *testing.T
	keyboard *os.File
	question string
	answer   string
	shown    strings.Builder
}

func (s *typesWhenAsked) Write(p []byte) (int, error) {
	s.shown.Write(p)
	if s.answer != "" && strings.Contains(s.shown.String(), s.question) {
		if _, err := s.keyboard.WriteString(s.answer); err != nil {
			s.t.Error(err)
		}
		s.answer = ""
	}
	return len(p), nil
}

// TestAnAnswerIsTypedAfterItsQuestion: keys pressed before a question is on the screen answer nothing. An Enter from
// before took the default, which for tego uninstall and tego update is yes.
func TestAnAnswerIsTypedAfterItsQuestion(t *testing.T) {
	for name, ask := range map[string]func(in io.Reader, out io.Writer) (bool, error){
		"askYesNo": func(in io.Reader, out io.Writer) (bool, error) {
			return askYesNo(newLineAnswers(in), out, "Remove it?", true)
		},
		"a second question": func(in io.Reader, out io.Writer) (bool, error) {
			answers := newLineAnswers(in) // it holds what one read of the terminal gave: more than the first answer
			if first, err := answers.line(); err != nil || first != "y\n" {
				t.Errorf("the first answer is %q, %v", first, err)
			}
			return askYesNo(answers, out, "Remove it?", true)
		},
		"askedYes": func(in io.Reader, out io.Writer) (bool, error) {
			return askedYes(in, out, "Remove it? [y/N] "), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			keyboard, terminal := scopePTY(t)
			const ahead = "y\ny\n\n"
			if _, err := keyboard.WriteString(ahead); err != nil {
				t.Fatal(err)
			}
			testutil.Eventually(t, func() bool {
				n, err := unix.IoctlGetInt(int(terminal.Fd()), unix.TIOCINQ)
				return err == nil && n > 0
			}, "the keys typed ahead reach the terminal")
			screen := &typesWhenAsked{t: t, keyboard: keyboard, question: "Remove it?", answer: "n\n"}
			if yes, err := ask(terminal, screen); yes || err != nil {
				t.Errorf("the answer is yes (%v), %v; the person typed n after the question", yes, err)
			}
		})
	}
}
