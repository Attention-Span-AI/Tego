// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/attention-span-ai/tego/internal/contractsrc"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// PrintList writes the newcomer list. Verbose includes full hashes, compile
// context and all warnings. First errors and discovery roots are always shown.
func PrintList(w io.Writer, c Catalog, verbose bool) error {
	p := &listPrinter{w: w}
	if g := c.General; g != nil {
		p.general(g)
	}
	p.line("Contracts found: %d", len(c.Contracts))
	if len(c.Contracts) == 0 {
		p.line("No contracts were found.")
	}
	if len(c.Contracts) > 0 {
		p.table(c.Contracts, verbose)
	}
	for _, e := range c.Contracts {
		p.details(e, verbose)
	}
	p.line("Looked in:")
	for _, r := range c.Roots {
		p.line("  %s: %s (%s)", r.Kind, r.Path, r.State)
		if r.Problem != "" {
			p.line("    %s", r.Problem)
		}
	}
	for _, d := range c.Issues {
		p.line("  %s", diagnosticWords(d))
	}
	if c.Incomplete {
		p.line("The list is incomplete; see the findings above.")
	}
	p.line("%s", c.Context)
	p.line("%s", c.Footer)
	return p.err
}

// listPrinter writes the list's lines to w, each with its text made printable. After the first write error it writes
// nothing more, and err keeps that error.
type listPrinter struct {
	w   io.Writer
	err error
}

func (p *listPrinter) line(format string, args ...any) {
	if p.err != nil {
		return
	}
	for i, v := range args {
		if s, ok := v.(string); ok {
			args[i] = record.Printable(s)
		}
	}
	_, p.err = fmt.Fprintf(p.w, format+"\n", args...)
}

// general prints the general contract's state, sources and profiles.
func (p *listPrinter) general(g *contractsrc.General) {
	p.line("General contract: %s", g.State)
	p.line("%s", g.Note)
	if g.Hash != "" {
		p.line("General hash: %s", g.Hash)
	}
	if g.Scope != "" {
		p.line("Scope: %s", g.Scope)
	}
	for _, source := range g.Sources {
		p.line("  %s: %s (%s)", source.Layer, source.Path, string(source.State))
		if source.SHA256 != "" {
			p.line("    source sha256: %s", source.SHA256)
		}
		if source.Owner != nil {
			p.line("    owner uid=%d mode=%s; resolved %s", *source.Owner, source.Mode, source.Resolved)
		}
		if source.Reason != "" {
			p.line("    %s", source.Reason)
		}
	}
	for _, pr := range g.Profiles {
		p.line("  profile %s (%s): %s", pr.Name, string(pr.Kind), pr.SHA256)
	}
	for _, d := range g.Diagnostics {
		p.line("  %s", d.Error())
	}
	p.line("Machine baseline: locked. Configured entries are NOT YET APPLIED to runs.")
	p.line("Agents outside a Tego run are not held to these rules. Existing own contracts keep their rules until you choose to migrate them.")
}

// table prints one row per contract, in columns.
func (p *listPrinter) table(entries []Entry, verbose bool) {
	tw := tabwriter.NewWriter(p.w, 0, 4, 2, ' ', 0)
	if p.err == nil {
		_, p.err = fmt.Fprintln(tw, "NAME\tFILE\tCHECK\tCONTRACT HASH\tLAST RAN\tTIER\tSAME TEXT AS LAST RUN")
	}
	for _, e := range entries {
		check := e.State
		if e.Ambiguous {
			check += "; ambiguous name"
		}
		hash := e.Hash
		if hash == "" {
			hash = "unknown"
		} else if !verbose {
			hash = hash[:12]
		}
		last, tier, same := "never", "-", "-"
		if r := e.LastRun; r != nil {
			last = r.At.UTC().Format(time.RFC3339)
			tier = r.Tier
			same = r.SameContract
		}
		cols := []string{e.Name, e.Path, check, hash, last, tier, same}
		for i := range cols {
			cols[i] = record.Printable(cols[i])
		}
		if p.err == nil {
			_, p.err = fmt.Fprintln(tw, strings.Join(cols, "\t"))
		}
	}
	if flushErr := tw.Flush(); p.err == nil {
		p.err = flushErr
	}
}

// details prints what lies under the table for one contract: with verbose, where it was found and its last run; and its
// diagnostics (every one when verbose, else the first error).
func (p *listPrinter) details(e Entry, verbose bool) {
	if verbose {
		p.line("%s: cwd %s; found in %s", e.Path, e.Cwd, strings.Join(e.FoundIn, ", "))
		for _, alias := range e.Aliases {
			p.line("  also found as %s", alias)
		}
		if e.LastRun != nil {
			hash := e.LastRun.ContractHash
			if hash == "" {
				hash = "unknown"
			}
			p.line("  last run %s; recorded contract hash %s", e.LastRun.ID, hash)
		}
	}
	first := true
	for _, d := range e.Diagnostics {
		if verbose || (first && d.Severity == agent.SeverityError) {
			p.line("  %s", diagnosticWords(d))
			if d.Severity == agent.SeverityError {
				first = false
			}
		}
	}
}

// PrintShow writes each compiled rule with provenance, using the existing rule
// view's words. Verbose appends exactly the table that tego compile prints.
func PrintShow(w io.Writer, s Show, verbose bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Contract %s\nFile: %s\nCheck: %s\nContract hash: %s\n", record.Printable(s.Contract.Name), record.Printable(s.Contract.Path), s.Contract.State, s.Contract.Hash)
	for _, r := range s.Rules {
		fmt.Fprintf(&b, "  %s [%s]\n", record.Printable(r.Words), record.Printable(r.Key))
		for _, source := range r.Sources {
			where := source.Kind
			if source.File != "" {
				where += " " + source.File
				if source.Line > 0 {
					where += ":" + strconv.Itoa(source.Line)
				}
			}
			fmt.Fprintf(&b, "    from %s\n", record.Printable(where))
		}
	}
	for _, d := range s.Contract.Diagnostics {
		if verbose || d.Severity == agent.SeverityError {
			fmt.Fprintf(&b, "  %s\n", record.Printable(diagnosticWords(d)))
		}
	}
	if verbose && s.Table != "" {
		b.WriteString("\nCompiled table (tego compile):\n")
		b.WriteString(s.Table)
	}
	fmt.Fprintf(&b, "%s\n%s\n", s.Context, s.Footer)
	_, err := io.WriteString(w, b.String())
	return err
}

func diagnosticWords(d Diagnostic) string {
	return (agent.Diagnostic{File: d.File, Line: d.Line, Col: d.Column, Code: d.Code, Message: d.Message, Severity: d.Severity}).Error()
}
