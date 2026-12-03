// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// hinted is an input with the guide's key hint under it, or, while the input refuses what was typed, the reason in red.
// Huh's own footer (help and errors, after a blank line) is off, so the hint sits right under the input.
type hinted struct {
	huh.Field
	g        *walk
	hint     string
	finished bool // Huh blurred the single field after accepting it
	mask     bool // a secret: Huh masks it with *, shown here as •

	// A list longer than guideListRows scrolls; Huh scrolls only as far as keeps the cursor in view, so top follows the
	// hovered item the same way, and the hint says how many items are out of view.
	items   int
	hovered func() (int, bool)
	top     int
}

func (h *hinted) Update(msg tea.Msg) (huh.Model, tea.Cmd) {
	// Huh 2.0.3 can leave an empty filtered checklist's cursor at -1
	// after any downward binding. Normalize that empty-list position before
	// it can be used after clearing the filter; keep every key's meaning.
	ms, checklist := h.Field.(*huh.MultiSelect[int])
	empty := false
	if checklist {
		_, visible := ms.Hovered()
		empty = !visible
	}
	m, c := h.Field.Update(msg)
	if empty {
		_, reset := ms.Update(tea.KeyPressMsg{Code: tea.KeyUp})
		c = tea.Batch(c, reset)
	}
	if f, ok := m.(huh.Field); ok {
		h.Field = f
	}
	return h, c
}

func (h *hinted) Blur() tea.Cmd {
	h.finished = true
	return h.Field.Blur()
}

func (h *hinted) View() string {
	v := h.Field.View()
	if h.mask {
		v = strings.ReplaceAll(v, "*", "•") // Huh's Input has no way to set its mask character
	}
	if err := h.Error(); err != nil {
		return v + "\n" + colInput + h.g.red + "✗ " + err.Error() + h.g.offEsc
	}
	return v + "\n" + colInput + h.g.dim + h.more() + h.hint + h.g.offEsc
}

// more is "↑ 2 more · ↓ 3 more · " for a list with items out of view, or "".
func (h *hinted) more() string {
	if h.items <= guideListRows || h.hovered == nil {
		return ""
	}
	c, _ := h.hovered()
	h.top = min(max(h.top, c-guideListRows+1), c)
	out := ""
	if h.top > 0 {
		out += fmt.Sprintf("↑ %d more · ", h.top)
	}
	if below := h.items - h.top - guideListRows; below > 0 {
		out += fmt.Sprintf("↓ %d more · ", below)
	}
	return out
}

// ask shows one input; a person who leaves it (Ctrl-C) gets errStopped.
func (g *walk) ask(h *hinted) error {
	h.g = g
	out := g.out
	if o, ok := out.(*outputWriter); ok {
		if f, ok := o.dst.(*os.File); ok {
			out = f // Huh draws only on the terminal's own file: through a writer that wraps it, it draws nothing
		}
	}
	form := huh.NewForm(huh.NewGroup(h)).WithInput(g.in).WithOutput(out).
		WithAccessible(g.accessible).WithTheme(g.theme()).WithShowHelp(false).WithShowErrors(false)
	ctx := g.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return errStopped
	}
	var err error
	if g.terminal != nil {
		err = g.terminal.runForm(ctx, form, h, out)
	} else {
		err = form.RunWithContext(ctx)
	}
	if ctx.Err() != nil {
		return errStopped
	}
	if errors.Is(err, huh.ErrUserAborted) {
		return errStopped
	}
	return err
}

// choice is one item of a list or a checklist: its name, and what it means in a few words.
type choice struct {
	name, desc  string
	recommended bool // the safe default: first, with the cursor on it
	checked     bool // in a checklist, checked to start with
}

// labels are the items' lines: the name (with "(recommended)"), then the description in a second, dim column.
func (g *walk) labels(items []choice) []string {
	names := make([]string, len(items))
	width := 0
	for i, c := range items {
		names[i] = c.name
		if c.recommended {
			names[i] += " (recommended)"
		}
		width = max(width, len(names[i]))
	}
	for i, c := range items {
		if c.desc != "" {
			names[i] = fmt.Sprintf("%-*s   %s%s%s", width, names[i], g.dim, c.desc, g.offEsc)
		}
	}
	return names
}

// chooseOne asks q with a list and returns the index picked. A yes/no question is a two-item list too.
func (g *walk) chooseOne(q string, items []choice) (int, error) {
	if g.accessible && g.terminal != nil {
		return g.accessibleSelect(q, items)
	}
	labels := g.labels(items)
	opts := make([]huh.Option[int], len(items))
	for i := range items {
		opts[i] = huh.NewOption(labels[i], i)
	}
	pick := 0
	sel := huh.NewSelect[int]().Title(g.question(q)).Options(opts...).Value(&pick)
	if len(items) > guideListRows {
		sel = sel.Height(guideListRows + 1) // and the question's line
	}
	if err := g.ask(&hinted{Field: sel, hint: "↑/↓ move · enter select", items: len(items), hovered: sel.Hovered}); err != nil {
		return 0, err
	}
	g.answered(q, items[pick].name)
	return pick, nil
}

// chooseSeveral asks q with a checklist and returns the indexes checked; one must stay checked.
func (g *walk) chooseSeveral(q string, items []choice) ([]int, error) {
	if g.accessible && g.terminal != nil {
		return g.accessibleSeveral(q, items)
	}
	labels := g.labels(items)
	opts := make([]huh.Option[int], len(items))
	for i, c := range items {
		opts[i] = huh.NewOption(labels[i], i).Selected(c.checked)
	}
	var picked []int
	ms := huh.NewMultiSelect[int]().Title(g.question(q)).Options(opts...).Value(&picked).Validate(func(s []int) error {
		if len(s) == 0 {
			return errors.New("keep at least one checked")
		}
		return nil
	})
	ms = ms.Height(min(len(items), guideListRows) + 1) // Huh's own height leaves the last item out; +1 for the question
	if err := g.ask(&hinted{Field: ms, hint: "↑/↓ move · space toggle · enter done", items: len(items), hovered: ms.Hovered}); err != nil {
		return nil, err
	}
	names := make([]string, len(picked))
	for i, p := range picked {
		names[i] = items[p].name
	}
	g.answered(q, strings.Join(names, ", "))
	return picked, nil
}

// typeText asks q with a text field showing example in gray. A secret shows as dots, and its answer is never echoed.
// valid says in one line what is wrong with an answer; the field stays open until it passes.
func (g *walk) typeText(q, example string, secret bool, valid func(string) error) (string, error) {
	if g.accessible && g.terminal != nil {
		return g.accessibleText(q, secret, valid)
	}
	val := ""
	in := huh.NewInput().Title(g.question(q)).Placeholder(example).Prompt(colInput).Value(&val)
	if valid != nil {
		in = in.Validate(valid)
	}
	if secret {
		in = in.EchoMode(g.hiddenEcho())
	}
	if err := g.ask(&hinted{Field: in, hint: "enter confirm", mask: secret}); err != nil {
		return "", err
	}
	val = strings.TrimSpace(val)
	shown := val
	if secret {
		shown = "••••••••"
	}
	g.answered(q, shown)
	return val, nil
}

// guideListRows is how many items a list shows; a longer one scrolls inside them.
const guideListRows = 6

// yesNoItems is a yes/no question's two items, the recommended one first.
func yesNoItems(yesDesc, noDesc string, yesFirst bool) []choice {
	yes, no := choice{name: "Yes", desc: yesDesc}, choice{name: "No", desc: noDesc}
	if yesFirst {
		yes.recommended = true
		return []choice{yes, no}
	}
	no.recommended = true
	return []choice{no, yes}
}

// errStopped is the person leaving the guide.
var errStopped = errors.New("stopped")

// errGuideBack sends the guide back to its first question: the person left an installer or a sign-in, or chose another
// agent where a login is asked.
var errGuideBack = errors.New("back to the first question")

// lineReader hands its reader over one line per Read, so each plain prompt, which opens its own scanner, reads only its
// own answer.
type lineReader struct {
	r    *bufio.Reader
	rest []byte
}

// hiddenEcho is how a pasted token shows: hidden, except on plain input that is not a terminal (a test's answers),
// where nothing can hide it.
func (g *walk) hiddenEcho() huh.EchoMode {
	if _, ok := g.in.(*lineReader); ok {
		return huh.EchoModeNormal
	}
	return huh.EchoModePassword
}

func (l *lineReader) Read(p []byte) (int, error) {
	if len(l.rest) == 0 {
		line, err := l.r.ReadBytes('\n')
		if len(line) == 0 {
			return 0, err
		}
		l.rest = line
	}
	n := copy(p, l.rest)
	l.rest = l.rest[n:]
	return n, nil
}
