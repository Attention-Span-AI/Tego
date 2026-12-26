// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
)

// The guide's columns: a step's label at column 3, its lines at column 8, an open input and its key hint at column 10,
// details at column 12. Each mark and colour means one thing: ? (cyan) a question, ! (yellow) do this now, ✓ (green)
// done, ✗ (red) a problem and its fix, dim a detail or a key hint, bold a command to type.
const (
	colTop    = "  "
	colStep   = "       "
	colInput  = "  " // under colStep: Huh's form is drawn at colStep
	colDetail = "           "
)

// walk is the terminal the guide talks on: questions through Huh, results as one line each.
type walk struct {
	startPath                                   string
	startLogins                                 map[string]string
	pathExport                                  string
	unsetLogins                                 []string
	ctx                                         context.Context
	terminal                                    *guideTerminal
	in                                          io.Reader
	out                                         io.Writer
	tty                                         bool   // a person at a terminal (not a test's plain input)
	accessible                                  bool   // plain prompts: no terminal drawing (tests, TERM=dumb, a terminal without a size)
	col                                         string // where results and questions start: colStep in the guide
	dcol                                        string // where detail and command lines start; empty is colDetail, under the guide's step text
	green, red, yellow, cyan, dim, bold, offEsc string
	check                                       *machineCheck // the welcome's machine check, until storeCheck stores it
}

// newWalk talks on in and out. tty is a real terminal: colour and Huh's drawn prompts; otherwise plain prompts that read
// one line per answer.
func newWalk(in io.Reader, out io.Writer, tty bool) *walk {
	g := &walk{startPath: os.Getenv("PATH"), startLogins: make(map[string]string), in: in, out: out, tty: tty, accessible: !tty || os.Getenv("TERM") == "dumb" || noSize(out), col: colStep}
	for _, a := range guideAgents {
		for _, login := range a.logins {
			if value, set := os.LookupEnv(login.envVar); set {
				g.startLogins[login.envVar] = value
			}
		}
	}
	if f, ok := in.(*os.File); g.accessible && !(ok && isTerminalFile(f)) {
		// Not a terminal (a test's answers): each plain prompt opens its own scanner, so each gets one line. A
		// terminal already hands over one line per read, and Huh's hidden input needs the terminal itself.
		g.in = &lineReader{r: bufio.NewReader(in)}
	}
	if tty && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		g.green, g.red, g.yellow, g.cyan, g.dim, g.bold, g.offEsc = "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[2m", "\033[1m", "\033[0m"
	}
	return g
}

func (g *walk) line(format string, a ...any) { fmt.Fprintf(g.out, format+"\n", a...) }

func (g *walk) top(s string) { g.line("%s%s", colTop, s) }

func (g *walk) ok(s string) { g.line("%s%s✓%s %s", g.col, g.green, g.offEsc, s) }

func (g *walk) bad(s string) { g.line("%s%s✗%s %s", g.col, g.red, g.offEsc, s) }

func (g *walk) todo(s string) { g.line("%s%s!%s %s", g.col, g.yellow, g.offEsc, s) }

func (g *walk) detail(s string) { g.line("%s%s%s%s", g.detailCol(), g.dim, s, g.offEsc) }

func (g *walk) cmd(s string) { g.line("%s%s%s%s", g.detailCol(), g.bold, s, g.offEsc) }

// detailCol is where a detail or a command line starts: under the guide's step text, or where a screen with no step
// column (tego update) asked for it.
func (g *walk) detailCol() string {
	if g.dcol != "" {
		return g.dcol
	}
	return colDetail
}

// question is a question as every input shows it: a cyan ? and the words.
func (g *walk) question(q string) string { return g.cyan + "?" + g.offEsc + " " + q }

// answered keeps a question and its answer on screen: Huh's drawn form clears itself once answered, and its plain
// prompts already show both.
func (g *walk) answered(q, a string) {
	if !g.accessible {
		g.line("%s%s  %s%s%s", g.col, g.question(q), g.bold, a, g.offEsc)
	}
}

// theme is the one look every input shares: drawn at colStep, no border, the input under the question at colInput,
// > as the cursor in lists and checklists, [x] for a checked item, a gray example in an empty field. The key hint and
// an error are drawn by hinted, under the input.
//
// Huh asks its theme for the styles again for every part of every line it draws, and only reads them, so each shade is
// built once for a form: building them each time was more than half of the work behind a key press.
func (g *walk) theme() huh.Theme {
	build := func(isDark bool) func() *huh.Styles {
		return sync.OnceValue(func() *huh.Styles { return g.styles(isDark) })
	}
	dark, light := build(true), build(false)
	return huh.ThemeFunc(func(isDark bool) *huh.Styles {
		if isDark {
			return dark()
		}
		return light()
	})
}

// styles is theme's look for a dark or a light terminal.
func (g *walk) styles(isDark bool) *huh.Styles {
	t := huh.ThemeBase(isDark)
	t.Form.Base = lipgloss.NewStyle().MarginLeft(len(g.col))
	t.Focused.Base = lipgloss.NewStyle()
	t.Focused.Title = lipgloss.NewStyle()
	t.Focused.ErrorIndicator = lipgloss.NewStyle()
	t.Focused.ErrorMessage = lipgloss.NewStyle()
	t.Focused.SelectSelector = lipgloss.NewStyle().SetString(colInput + "> ")
	t.Focused.MultiSelectSelector = lipgloss.NewStyle().SetString(colInput + "> ")
	t.Focused.SelectedOption = lipgloss.NewStyle().Bold(true)
	t.Focused.UnselectedOption = lipgloss.NewStyle()
	t.Focused.SelectedPrefix = lipgloss.NewStyle().SetString("[x] ")
	t.Focused.UnselectedPrefix = lipgloss.NewStyle().SetString("[ ] ")
	t.Focused.TextInput.Prompt = lipgloss.NewStyle()
	t.Focused.TextInput.Placeholder = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	t.Blurred = t.Focused
	t.Blurred.MultiSelectSelector = lipgloss.NewStyle().SetString(colInput + "  ")
	return t
}
