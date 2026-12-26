// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// Decision is an explicit grant in the draft, never an inferred permission.
type Decision struct {
	ID, Key, Entry, Sentence, Host, Err, Target string
	Drop, Address                               bool
	Line                                        int
}

func decisionID(key, entry string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(key+"\x00"+entry)))[:16]
}

func nodeAt(n *yaml.Node, keys ...string) *yaml.Node {
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	for _, key := range keys {
		if n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				next = n.Content[i+1]
				break
			}
		}
		if next == nil {
			return nil
		}
		n = next
	}
	return n
}

func setNode(n *yaml.Node, key string, value any) error {
	if n.Kind == yaml.DocumentNode {
		n = n.Content[0]
	}
	parts := strings.Split(key, ".")
	for _, part := range parts[:len(parts)-1] {
		child := nodeAt(n, part)
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part}, child)
		}
		if child.Kind != yaml.MappingNode {
			return fmt.Errorf("%s is not a section; edit it in Full", part)
		}
		n = child
	}
	v, err := valueNode(value)
	if err != nil {
		return err
	}
	k := parts[len(parts)-1]
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == k {
			n.Content[i+1] = v
			return nil
		}
	}
	n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, v)
	return nil
}

// valueNode is value as a node. A list in which a string holds a line break or another character that does not print is
// made here, those strings double-quoted: the library writes them as a block, which does not carry each one whole.
func valueNode(value any) (*yaml.Node, error) {
	odd := func(s string) bool { return strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) }
	list, ok := value.([]string)
	if !ok || !slices.ContainsFunc(list, odd) {
		v := &yaml.Node{}
		return v, v.Encode(value)
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, s := range list {
		n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
		if odd(s) {
			n.Style = yaml.DoubleQuotedStyle
		}
		seq.Content = append(seq.Content, n)
	}
	return seq, nil
}

func (s *Service) builderSource(ctx context.Context, p *NewPlan, req NewReq) *setup.Result {
	text := req.Text
	if req.Text != nil && len(req.Text) == 0 {
		p.Problems = append(p.Problems, "The draft is empty. Add contract YAML in Full before checking.")
		return nil
	}
	var retained *setup.Result
	if req.Draft != "" {
		var err error
		retained, err = s.restoreDraft(req, p)
		if err != nil {
			p.Problems = append(p.Problems, err.Error())
			return nil
		}
		if len(req.Text) == 0 {
			p.Problems = append(p.Problems, "The draft is empty. Add contract YAML in Full before checking.")
			return nil
		}
		text = retained.Contract
	}
	if len(text) == 0 {
		text = []byte("version: 0\nname: " + strconv.Quote(p.Name) + "\ncommand: [true]\nfs:\n  write: []\nexec:\n  allow: []\nnet:\n  allow: []\nenv:\n  pass: []\n")
		// YAML true is a boolean, while a command is always a string.
		text = bytes.ReplaceAll(text, []byte("command: [true]"), []byte("command: [\"true\"]"))
	}
	if len(req.Text) == 0 && strings.TrimSpace(req.Command) != "" {
		argv := strings.Fields(req.Command)
		if strings.ContainsAny(req.Command, "|&;<>()$`\\\"'*?[]#~=%{}\n") {
			argv = []string{"/bin/sh", "-c", req.Command}
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(text, &doc); err != nil {
			return nil
		}
		if err := setNode(&doc, "command", argv); err != nil {
			return nil
		}
		var err error
		if text, err = encodeIndented(&doc); err != nil {
			return nil
		}
	}
	if len(req.Text) == 0 && req.Blank && (len(req.Writes) > 0 || len(req.Hosts) > 0 || len(req.Pass) > 0 || len(req.AskRead) > 0) {
		var doc yaml.Node
		if err := yaml.Unmarshal(text, &doc); err != nil {
			return nil
		}
		for key, entries := range map[string][]string{"fs.write": req.Writes, "net.allow": req.Hosts, "env.pass": req.Pass, "fs.ask_read": req.AskRead} {
			if len(entries) > 0 {
				if err := setNode(&doc, key, entries); err != nil {
					return nil
				}
			}
		}
		var err error
		if text, err = encodeIndented(&doc); err != nil {
			return nil
		}
	}
	if has, _ := rulesview.SetsEnv(string(text)); has && retained == nil {
		p.Problems = append(p.Problems, "New environment values cannot be saved from a page. Use env.pass names, or set env.set in a terminal.")
		return nil
	}
	if len(text) > agent.MaxContractSize {
		p.Problems = append(p.Problems, "The draft is too large. Use a contract under 1 MiB.")
		return nil
	}
	if retained != nil {
		return retained
	}
	return &setup.Result{Contract: bytes.Clone(text)}
}

// builderChoices edits only grants the posted draft already spells. A no-op preserves bytes and comments.
// Compilation is the product compiler below; this YAML walk is an editor, never a validator.
func (s *Service) builderChoices(ctx context.Context, p *NewPlan, req NewReq, res *setup.Result) error {
	p.Source = bytes.Clone(res.Contract)
	e := &choiceEditor{p: p, req: req}
	if yaml.Unmarshal(res.Contract, &e.doc) == nil && len(e.doc.Content) == 1 && e.doc.Content[0].Kind == yaml.MappingNode {
		if err := e.edit(); err != nil {
			return err
		}
		e.readBack()
		if e.changed {
			b, err := encodeIndented(&e.doc)
			if err != nil {
				return err
			}
			res.Contract = b
		}
	}
	if e.changed {
		e.setLines(res.Contract)
	}
	p.OK = true
	return nil
}

// encodeIndented writes doc as YAML indented by two spaces.
func encodeIndented(doc *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// choiceEditor applies the Simple page's choices to a parsed draft and records each grant's decision in the plan.
type choiceEditor struct {
	doc     yaml.Node
	p       *NewPlan
	req     NewReq
	changed bool
}

// edit applies the choices in the order the page lists them: the grants kept or dropped, the switches, the questions.
func (e *choiceEditor) edit() error {
	for _, key := range []string{"fs.write", "exec.allow", "net.allow"} {
		if err := e.decideGrants(key); err != nil {
			return err
		}
	}
	if e.req.Switches {
		if err := e.applySwitches(); err != nil {
			return err
		}
		if e.req.RemoveWall {
			e.removeDefaultWall()
		}
	}
	if e.req.WantAsk && len(e.req.AskHosts) == 0 {
		return fmt.Errorf("type at least one host and port in Hosts to ask about")
	}
	return e.applyAsk()
}

// decideGrants records a decision for each entry of the list at key, drops the ones the person dropped, and gives a
// raw address the host name they typed.
func (e *choiceEditor) decideGrants(key string) error {
	seq := nodeAt(&e.doc, strings.Split(key, ".")...)
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	kept := make([]*yaml.Node, 0, len(seq.Content))
	for _, v := range seq.Content {
		if v.Kind != yaml.ScalarNode {
			kept = append(kept, v)
			continue
		}
		d := e.decision(key, v)
		if host := strings.TrimSpace(e.req.NameHosts[d.ID]); host != "" && d.Address {
			if err := e.nameHost(&d, v, host); err != nil {
				e.p.Decisions = append(e.p.Decisions, d)
				return err
			}
		}
		e.p.Decisions = append(e.p.Decisions, d)
		if d.Drop {
			e.changed = true
		} else {
			kept = append(kept, v)
		}
	}
	seq.Content = kept
	return nil
}

// writeEntryShown is an fs.write entry as the page spells it: from the project folder dir (./out/) when it lies inside
// it, and ./ for the folder itself.
func writeEntryShown(dir, entry string) string {
	if dir == "" || !filepath.IsAbs(entry) {
		return entry
	}
	rel, err := filepath.Rel(dir, entry)
	if err != nil || !filepath.IsLocal(rel) {
		return entry
	}
	if rel == "." {
		return "./"
	}
	shown := "./" + filepath.ToSlash(rel)
	if strings.HasSuffix(entry, "/") {
		shown += "/"
	}
	return shown
}

// decision is what the page shows for one entry: its sentence, and whether the person dropped it.
func (e *choiceEditor) decision(key string, v *yaml.Node) Decision {
	d := Decision{ID: decisionID(key, v.Value), Key: key, Entry: v.Value, Line: v.Line, Address: key == "net.allow" && addressEntry(v.Value)}
	d.Drop = slices.Contains(e.req.Drop, d.ID)
	d.Target = v.Value
	fromRun := e.p.FromRun != ""
	switch key {
	case "fs.write":
		entry := writeEntryShown(e.p.Dir, v.Value)
		d.Sentence = "May write " + entry
		if fromRun {
			d.Sentence = "Wrote files in " + entry
		}
	case "exec.allow":
		d.Sentence = "May run " + v.Value
		if fromRun {
			d.Sentence = "Ran " + v.Value
		}
	case "net.allow":
		d.Sentence = "May connect to " + v.Value
		if fromRun {
			d.Sentence = "Connected to " + v.Value
		}
	}
	return d
}

// nameHost replaces a raw address by the host name the person typed. The answer is explicit and keeps the original
// transport and port. The real compiler checks the endpoint.
func (e *choiceEditor) nameHost(d *Decision, v *yaml.Node, host string) error {
	d.Host = host
	original := v.Value
	prefix := ""
	for _, scheme := range []string{"tcp://", "udp://"} {
		if strings.HasPrefix(original, scheme) {
			prefix = scheme
			original = strings.TrimPrefix(original, scheme)
		}
	}
	port := original[strings.LastIndex(original, ":")+1:]
	if strings.ContainsAny(host, "/:[] \t\r\n") {
		d.Err = "Type a host name without a port or scheme for " + d.Entry
		return fmt.Errorf("name it: %s", d.Err)
	}
	v.Value = prefix + host + ":" + port
	d.Target = v.Value
	e.changed = true
	return nil
}

// applySwitches sets reason.reads and limits.wall from the page's switches.
func (e *choiceEditor) applySwitches() error {
	reads := "off"
	if e.req.Reads {
		reads = "on"
	}
	rn := nodeAt(&e.doc, "reason", "reads")
	// An unchecked switch preserves absent/auto (and invalid text for Full to fix). Only an explicit change to or from
	// on rewrites this field.
	if e.req.Reads && (rn == nil || rn.Value != "on") || !e.req.Reads && rn != nil && rn.Value == "on" {
		if err := setNode(&e.doc, "reason.reads", reads); err != nil {
			return err
		}
		e.changed = true
	}
	if e.req.Wall != "" {
		wn := nodeAt(&e.doc, "limits", "wall")
		if wn == nil || wn.Value != e.req.Wall {
			if err := setNode(&e.doc, "limits.wall", e.req.Wall); err != nil {
				return err
			}
			e.changed = true
		}
	}
	return nil
}

// removeDefaultWall drops limits.wall when it is the two hours the page offers by default.
func (e *choiceEditor) removeDefaultWall() {
	wn := nodeAt(&e.doc, "limits", "wall")
	if wn == nil || wn.Value != "2h" {
		return
	}
	parent := nodeAt(&e.doc, "limits")
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == "wall" {
			parent.Content = append(parent.Content[:i], parent.Content[i+2:]...)
			e.changed = true
			return
		}
	}
}

// applyAsk clears net.ask, or sets it to the hosts the person typed. One typed with no protocol is asked about for TCP
// (rule.AskEntry), unless the draft already lists it so.
func (e *choiceEditor) applyAsk() error {
	if e.req.DropAsk {
		if an := nodeAt(&e.doc, "net", "ask"); an != nil && an.Kind == yaml.SequenceNode && len(an.Content) > 0 {
			if err := setNode(&e.doc, "net.ask", []string{}); err != nil {
				return err
			}
			e.changed = true
		}
	}
	if len(e.req.AskHosts) == 0 {
		return nil
	}
	var have []string
	if an := nodeAt(&e.doc, "net", "ask"); an != nil && an.Kind == yaml.SequenceNode {
		for _, entry := range an.Content {
			have = append(have, entry.Value)
		}
	}
	want := make([]string, len(e.req.AskHosts))
	for i, h := range e.req.AskHosts {
		if want[i] = h; !slices.Contains(have, h) {
			want[i] = rule.AskEntry(h, agent.ProtoTCP)
		}
	}
	if slices.Equal(have, want) {
		return nil
	}
	if err := setNode(&e.doc, "net.ask", want); err != nil {
		return err
	}
	e.changed = true
	return nil
}

// readBack puts what the edited draft says (the wall, the questions, the reads switch) in the plan.
func (e *choiceEditor) readBack() {
	if wn := nodeAt(&e.doc, "limits", "wall"); wn != nil {
		e.p.Wall = wn.Value
	}
	if an := nodeAt(&e.doc, "net", "ask"); an != nil && an.Kind == yaml.SequenceNode {
		for _, v := range an.Content {
			e.p.AskHosts = append(e.p.AskHosts, v.Value)
		}
	}
	e.p.Reads = false
	if rn := nodeAt(&e.doc, "reason", "reads"); rn != nil {
		e.p.Reads = rn.Value == "on"
	}
}

// setLines points each kept decision at its line in the contract as rewritten; a dropped one has none.
func (e *choiceEditor) setLines(contract []byte) {
	var rendered yaml.Node
	if yaml.Unmarshal(contract, &rendered) != nil {
		return
	}
	for i := range e.p.Decisions {
		d := &e.p.Decisions[i]
		if d.Drop {
			d.Line = 0
			continue
		}
		if seq := nodeAt(&rendered, strings.Split(d.Key, ".")...); seq != nil && seq.Kind == yaml.SequenceNode {
			for _, entry := range seq.Content {
				if entry.Value == d.Target {
					d.Line = entry.Line
					break
				}
			}
		}
	}
}

// EditDraft applies explicit Simple choices without saving or compiling. Callers must pass its result
// through PlanRaw/ApplyRaw or PlanNew/CreateNew; it grants no authority to write.
func EditDraft(req NewReq) ([]byte, []Decision, error) {
	p := &NewPlan{}
	res := &setup.Result{Contract: bytes.Clone(req.Text)}
	err := (&Service{}).builderChoices(context.Background(), p, req, res)
	return res.Contract, p.Decisions, err
}

// registryNoLinks rejects a configured contracts directory reached through a link. registry.Save's
// descriptor walk independently refuses links at every component, including agents/ at publication.
func registryNoLinks(path string) error {
	if path == "" {
		return nil
	}
	for p := filepath.Clean(path); p != "/" && p != "."; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("the contracts folder cannot be checked: %w", err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("the contracts folder uses a symbolic link at %s. Choose a real contracts folder; nothing was written", p)
		}
	}
	return nil
}
