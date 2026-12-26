// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ReadBackError is Text's error: the file it wrote does not say what the proposal lists. It is a fault in Tego, never
// in the run, so a caller writes nothing and says so.
type ReadBackError struct{ Why string }

func (e *ReadBackError) Error() string {
	return "the proposal does not read back as the rules it lists (" + e.Why + "); this is a fault in Tego, not in the run"
}

// ErrTooLarge is Text's error for a proposal larger than a contract may be: the run did more different things than one
// file can list.
var ErrTooLarge = errors.New("the proposal is larger than a contract may be")

// Text is the proposed file: YAML that agent.Load reads, with the comments a reviewer needs. It is loaded again before
// it is handed out: its rules must be exactly the proposal's items. A ReadBackError says they are not, ErrTooLarge that
// no contract could hold it, and there is then no text.
func (p *Proposal) Text() (string, error) {
	text := p.render()
	if len(text) > agent.MaxContractSize {
		return "", fmt.Errorf("%w (%d bytes, at most %d): the run did more different things than one contract can list; learn from a shorter run",
			ErrTooLarge, len(text), agent.MaxContractSize)
	}
	if err := p.readsBack(text); err != nil {
		return "", err
	}
	return text, nil
}

// readsBack is a ReadBackError unless text's rules are exactly the proposal's.
func (p *Proposal) readsBack(text string) error {
	got, err := rulesOf([]byte(text))
	if err != nil {
		return &ReadBackError{Why: record.Printable(err.Error())}
	}
	bare, err := agent.EncodeYAML(p.bare())
	if err != nil {
		return &ReadBackError{Why: record.Printable(err.Error())}
	}
	want, err := rulesOf(bare)
	if err != nil {
		return &ReadBackError{Why: record.Printable(err.Error())}
	}
	if !bytes.Equal(got, want) {
		return &ReadBackError{Why: firstDifference(got, want)}
	}
	return nil
}

// rulesOf is what the loader reads from a contract's text, as the bytes contract_hash covers: every rule, no comment.
func rulesOf(text []byte) ([]byte, error) {
	c, ds, err := agent.LoadBytes("proposal.yaml", text, nil)
	if err != nil {
		for _, d := range ds {
			if d.Severity == agent.SeverityError {
				return nil, fmt.Errorf("line %d: %s", d.Line, d.Message)
			}
		}
		return nil, err
	}
	return c.Canonical()
}

// bareContract is the proposal's rules alone, for the YAML library to write: Text's second way to the same rules, with
// none of render's text in it.
type bareContract struct {
	Version int               `yaml:"version"`
	Name    string            `yaml:"name"`
	Command []string          `yaml:"command"`
	Reason  map[string]string `yaml:"reason,omitempty"`
	FS      struct {
		Write []string `yaml:"write"`
	} `yaml:"fs"`
	Env struct {
		Keep []string          `yaml:"keep,omitempty"`
		Set  map[string]string `yaml:"set,omitempty"`
	} `yaml:"env,omitempty"`
	Exec struct {
		Allow []string `yaml:"allow"`
	} `yaml:"exec"`
	Net struct {
		Allow  []string `yaml:"allow"`
		Listen []string `yaml:"listen,omitempty"`
	} `yaml:"net"`
	Learn *record.LearnNote `yaml:"learn,omitempty"`
}

func (p *Proposal) bare() *bareContract {
	c := &bareContract{Name: p.Name, Command: p.Command}
	if p.ReasonReads {
		c.Reason = map[string]string{"reads": "on"}
	}
	c.FS.Write, c.Env.Keep, c.Exec.Allow, c.Net.Allow = values(p.Write), values(p.Keep), values(p.Exec), values(p.Net)
	c.Net.Listen = values(p.Listen)
	if p.TempFor != "" {
		c.Env.Set = map[string]string{}
		for _, name := range tempVars {
			c.Env.Set[name] = strings.Trim(tempValue, `"`)
		}
	}
	if w := p.withheldOnce(); len(w) > 0 {
		c.Learn = &record.LearnNote{Run: p.Run, Withheld: w}
	}
	return c
}

func values(items []Item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Value
	}
	return out
}

// firstDifference names the first line the two canonical texts do not share, for the fault's report.
func firstDifference(got, want []byte) string {
	g, w := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	i := 0
	for i < len(g) && i < len(w) && g[i] == w[i] {
		i++
	}
	at := func(lines []string) string {
		if i >= len(lines) {
			return "nothing"
		}
		return strconv.Quote(strings.TrimSpace(lines[i]))
	}
	return "the file says " + at(g) + " where the proposal says " + at(w)
}
