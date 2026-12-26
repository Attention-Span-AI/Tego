// SPDX-License-Identifier: AGPL-3.0-only

package inforce

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/attention-span-ai/tego/internal/check/compiledview"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"gopkg.in/yaml.v3"
)

type decl = compiledview.Declaration
type item = compiledview.Item
type limit = compiledview.Limit
type httpRule = compiledview.HTTPRule
type ingressRule = compiledview.IngressRule

var (
	newDecl    = compiledview.NewDeclaration
	limitKeys  = compiledview.LimitKeys
	readGate   = compiledview.ReadGate
	readAsk    = compiledview.ReadAsk
	mapGet     = compiledview.MapGet
	hostPort   = compiledview.HostPort
	sortLimits = compiledview.SortLimits
)

const kEnvSet = "env.set"
const kModels = "models"

// errNotMapping is a contract whose top level is not a mapping.
var errNotMapping = errors.New("inforce: the contract is not a YAML mapping")

// fromYAML reads a contract's text as written: the top file alone, never its profiles, and no value checked beyond
// what a sentence needs. It reads what LoadBytes would refuse, since it is the view of a contract that does not load.
func fromYAML(text []byte, path string) (decl, error) {
	d := newDecl(path)
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		return d, fmt.Errorf("inforce: %w", err)
	}
	if len(doc.Content) == 0 {
		return d, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return d, errNotMapping
	}
	r := &yamlReader{d: &d, path: path}
	d.Name = r.scalar(root, "name")
	d.Tier = r.scalar(root, "tier")
	d.Record = r.scalar(root, "record")
	d.HostSockets = r.scalar(root, "host_sockets") == "true"
	d.Setuid = r.scalar(root, "setuid") == "true"
	r.readExtends(mapGet(root, "extends"))
	r.readCommand(mapGet(root, "command"))
	r.readMCP(mapGet(root, "mcp"))
	r.readFS(mapGet(root, "fs"))
	r.readExec(mapGet(root, "exec"))
	r.readNet(mapGet(root, "net"))
	r.readEnv(mapGet(root, "env"))
	r.readModels(mapGet(root, "models"))
	r.readLimits(mapGet(root, "limits"))
	readAsk(&d, mapGet(root, "ask"), func(string) agent.Pos { return agent.Pos{} })
	r.readGateRules(mapGet(root, "gate"))
	return d, nil
}

// yamlReader reads the sections of one contract file into d.
type yamlReader struct {
	d    *decl
	path string
}

func (r *yamlReader) at(n *yaml.Node) agent.Pos {
	return agent.Pos{File: r.path, Line: n.Line, Col: n.Column}
}

// scalar is the text of n's scalar member key, "" when there is none.
func (r *yamlReader) scalar(n *yaml.Node, key string) string {
	if v := mapGet(n, key); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

// scalars are the scalar items of n's sequence member key.
func (r *yamlReader) scalars(n *yaml.Node, key string) []string {
	var out []string
	if v := mapGet(n, key); v != nil && v.Kind == yaml.SequenceNode {
		for _, e := range v.Content {
			if e.Kind == yaml.ScalarNode {
				out = append(out, e.Value)
			}
		}
	}
	return out
}

// seq adds the scalar items of n's sequence member key to the list "section.key", each with its position.
func (r *yamlReader) seq(n *yaml.Node, section, key string) {
	v := mapGet(n, key)
	if v == nil || v.Kind != yaml.SequenceNode {
		return
	}
	full := section + "." + key
	for _, e := range v.Content {
		if e.Kind == yaml.ScalarNode {
			r.d.Lists[full] = append(r.d.Lists[full], item{Entry: e.Value, Pos: r.at(e)})
		}
	}
}

func (r *yamlReader) readExtends(e *yaml.Node) {
	if e == nil {
		return
	}
	switch e.Kind {
	case yaml.ScalarNode:
		r.d.Extends = []string{e.Value}
	case yaml.SequenceNode:
		for _, x := range e.Content {
			r.d.Extends = append(r.d.Extends, x.Value)
		}
	}
}

func (r *yamlReader) readCommand(c *yaml.Node) {
	if c == nil || c.Kind != yaml.SequenceNode {
		return
	}
	for _, x := range c.Content {
		r.d.Command = append(r.d.Command, x.Value)
	}
	r.d.CmdPos = r.at(c)
}

func (r *yamlReader) readMCP(m *yaml.Node) {
	if m == nil || m.Kind != yaml.SequenceNode {
		return
	}
	r.d.MCP = len(m.Content)
	for _, e := range m.Content {
		if e.Kind != yaml.MappingNode {
			continue
		}
		s := compiledview.MCPServer{Name: r.scalar(e, "name"), URL: r.scalar(e, "url"), Pos: r.at(e),
			Relayed: mapGet(e, "tools") != nil || mapGet(e, "business_rules") != nil, BusinessRules: mapGet(e, "business_rules") != nil}
		if c := mapGet(e, "command"); c != nil && c.Kind == yaml.SequenceNode {
			for _, x := range c.Content {
				s.Command = append(s.Command, x.Value)
			}
		}
		r.d.MCPServers = append(r.d.MCPServers, s)
	}
}

func (r *yamlReader) readFS(fs *yaml.Node) {
	if fs == nil || fs.Kind != yaml.MappingNode {
		return
	}
	r.d.HasFS = true
	for _, k := range []string{"write", "ask", "deny_read", "ask_read", "deny_write", "watch"} {
		r.seq(fs, "fs", k)
	}
	if dr := mapGet(fs, "deny_read"); dr != nil && dr.Kind == yaml.SequenceNode && len(dr.Content) == 0 {
		r.d.DenyReadOff = true
		r.d.DenyReadPos = r.at(dr)
	}
}

func (r *yamlReader) readExec(ex *yaml.Node) {
	if ex == nil || ex.Kind != yaml.MappingNode {
		return
	}
	r.d.HasExec = true
	r.d.ExecAllowKey = mapGet(ex, "allow") != nil || (mapGet(ex, "deny") == nil && mapGet(ex, "ask") == nil)
	for _, k := range []string{"allow", "deny", "ask", "privileged"} {
		r.seq(ex, "exec", k)
	}
}

func (r *yamlReader) readNet(nt *yaml.Node) {
	d := r.d
	if nt == nil { // no net: section: Load gives it the default one (ADR 0179)
		d.HasNet, d.NetDefault = true, true
		return
	}
	if nt.Kind != yaml.MappingNode {
		return
	}
	if m := mapGet(nt, "mode"); m != nil && m.Value == agent.NetModeOpen {
		return // net: {mode: open}: every destination
	}
	d.HasNet = true
	for _, k := range []string{"allow", "ask", "listen"} {
		r.seq(nt, "net", k)
	}
	if own := mapGet(nt, "own_servers"); own != nil && own.Value == "true" {
		d.OwnServers, d.OwnServersPos = true, r.at(own)
	}
	if hs := mapGet(nt, "http"); hs != nil && hs.Kind == yaml.SequenceNode {
		for _, h := range hs.Content {
			if h.Kind == yaml.MappingNode {
				d.HTTP = append(d.HTTP, httpRule{Host: r.scalar(h, "host"), Allow: r.scalars(h, "allow"), Methods: r.scalars(h, "methods"), Pos: r.at(h)})
			}
		}
	}
	if in := mapGet(nt, "ingress"); in != nil && in.Kind == yaml.SequenceNode {
		d.IngressKey = true
		for _, rule := range in.Content {
			if rule.Kind == yaml.MappingNode {
				d.Ingress = append(d.Ingress, ingressRule{From: r.scalar(rule, "from"), To: r.scalar(rule, "to"), Pos: r.at(rule)})
			}
		}
	}
}

func (r *yamlReader) readEnv(env *yaml.Node) {
	if env == nil || env.Kind != yaml.MappingNode {
		return
	}
	d := r.d
	d.EnvPassKey = mapGet(env, "pass") != nil
	r.seq(env, "env", "pass")
	r.seq(env, "env", "deny")
	if set := mapGet(env, "set"); set != nil && set.Kind == yaml.MappingNode {
		// Names only: the value node is never read (TestNoEnvValues).
		for i := 0; i+1 < len(set.Content); i += 2 {
			k := set.Content[i]
			d.Lists[kEnvSet] = append(d.Lists[kEnvSet], item{Entry: k.Value, Pos: r.at(k)})
		}
		slices.SortStableFunc(d.Lists[kEnvSet], func(a, b item) int { return cmp.Compare(a.Entry, b.Entry) })
	}
}

func (r *yamlReader) readModels(ms *yaml.Node) {
	if ms == nil || ms.Kind != yaml.SequenceNode {
		return
	}
	for _, m := range ms.Content {
		if m.Kind != yaml.MappingNode {
			continue
		}
		port, _ := strconv.Atoi(r.scalar(m, "port"))
		r.d.Lists[kModels] = append(r.d.Lists[kModels], item{Entry: hostPort(r.scalar(m, "host"), port), Pos: r.at(m)})
	}
}

func (r *yamlReader) readLimits(lm *yaml.Node) {
	if lm != nil && lm.Kind == yaml.MappingNode {
		for _, k := range limitKeys {
			if v := mapGet(lm, k); v != nil && v.Kind == yaml.ScalarNode && v.Tag != "!!null" {
				r.d.Limits = append(r.d.Limits, limit{Key: k, Value: v.Value, Pos: r.at(v)})
			}
		}
	}
	sortLimits(r.d.Limits)
}

// readGateRules reads the gate section, and where each of its rules is written when the file's rule list is the one
// the gate parsed.
func (r *yamlReader) readGateRules(g *yaml.Node) {
	if g == nil {
		return
	}
	d := r.d
	d.Gate, d.GateBad = readGate(&agent.Contract{Gate: *g})
	if rs := mapGet(g, "rules"); rs != nil && rs.Kind == yaml.SequenceNode && len(rs.Content) == len(d.Gate.Rules()) {
		for _, n := range rs.Content {
			d.GatePos = append(d.GatePos, r.at(n))
		}
	}
}
