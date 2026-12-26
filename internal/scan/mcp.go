// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"io"
	"path/filepath"

	"github.com/attention-span-ai/tego/internal/scan/catalog"
	"github.com/attention-span-ai/tego/internal/scan/result"
)

type mcpServer struct {
	Name, Program, Transport string
	Scope                    string
	Arguments                int
}
type mcpObservation struct {
	RuleID, Path, Client, Scope string
	Server                      mcpServer
}
type mcpSnapshot struct {
	Items   []mcpObservation
	Sources []processSource
}

// Only the command's closed catalog id survives its scalar. Every argument,
// URL, header, environment and unknown value is validated and discarded.
func mcpProgram(s string) string {
	for _, r := range catalog.Rows() {
		for _, p := range r.Programs {
			if s == p || filepath.IsAbs(s) && filepath.Base(s) == p {
				return r.ID
			}
		}
	}
	return ""
}
func serverName(s string) bool { return len(s) > 0 && len(s) <= 256 && plainPath("/"+s) }

func parseMCPJSON(ctx context.Context, r io.Reader) ([]mcpServer, error) {
	return parseMCPJSONForProject(ctx, r, "")
}

// parseMCPJSONForProject reads the MCP servers a JSON settings file declares. With cwd set it also reads the servers
// that a ~/.claude.json keeps for that folder, under projects, and marks them local.
func parseMCPJSONForProject(ctx context.Context, r io.Reader, cwd string) ([]mcpServer, error) {
	p := &mcpJSONParser{s: manifestStream{ctx: ctx, r: bufio.NewReaderSize(io.LimitReader(r, manifestBytes+1), 4096)}, cwd: cwd, out: []mcpServer{}}
	if e := p.s.space(); e != nil {
		return nil, e
	}
	if e := p.object(0, mcpRoot, nil); e != nil {
		return nil, e
	}
	if e := p.s.space(); e != nil {
		return nil, e
	}
	if _, e := p.s.peek(); e != io.EOF {
		return nil, errSyntax
	}
	return p.out, nil
}

// mcpLevel is the kind of object the parser is inside. Keys it does not need, and their subtrees, are skipped with
// bounded bytes, depth and parsing time.
type mcpLevel int

const (
	mcpRoot         mcpLevel = iota + 1 // the file: mcpServers and, with a folder, projects
	mcpProjects                         // projects: one entry per folder; only the folder asked for is read
	mcpLocalProject                     // that folder's entry: only mcpServers is read
	mcpServers                          // mcpServers: one entry per server
	mcpServerEntry                      // one server: command, url, httpUrl, type, args
)

// mcpJSONParser reads one settings file. It keeps a server's program id, transport and argument count, never its
// values.
type mcpJSONParser struct {
	s   manifestStream
	cwd string
	out []mcpServer
}

// mcpMembers counts the keys of one object and refuses a repeated key.
type mcpMembers struct {
	seen    map[[32]byte]bool
	entries int
}

func (m *mcpMembers) add(key string) error {
	h := sha256.Sum256([]byte(key))
	if m.seen[h] {
		return errSyntax
	}
	m.seen[h] = true
	m.entries++
	if m.entries > 128 {
		return errLimit
	}
	return nil
}

// serverFields notes which of a server's launch fields were present; a server is a command or a URL, not both.
type serverFields struct{ command, url bool }

func (f serverFields) conflicts(server *mcpServer) bool {
	return f.command && f.url || f.command && server.Transport != "stdio" || f.url && server.Transport == "stdio"
}

// object reads one object of the given level. server is set only at mcpServerEntry.
func (p *mcpJSONParser) object(depth int, level mcpLevel, server *mcpServer) error {
	if depth > 32 {
		return errLimit
	}
	s := &p.s
	if e := s.token(); e != nil {
		return e
	}
	if e := s.want('{'); e != nil {
		return errSyntax
	}
	if e := s.space(); e != nil {
		return e
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	if b == '}' {
		return s.want('}')
	}
	members := mcpMembers{seen: map[[32]byte]bool{}}
	var fields serverFields
	for {
		key, e := p.memberKey(level, &members)
		if e != nil {
			return e
		}
		if e = s.colon(); e != nil {
			return e
		}
		if level == mcpServerEntry && isServerField(key) {
			if e = s.token(); e != nil {
				return e
			}
		}
		if e = p.member(depth, level, key, server, &fields); e != nil {
			return e
		}
		done, e := s.endOfEntry('}')
		if e != nil {
			return e
		}
		if done {
			if level == mcpServerEntry && fields.conflicts(server) {
				return errUnsupported
			}
			return nil
		}
	}
}

func isServerField(key string) bool {
	return key == "command" || key == "url" || key == "httpUrl" || key == "type" || key == "args"
}

// memberKey reads the next key. Only the keys the level needs are returned; any other key reads as "".
func (p *mcpJSONParser) memberKey(level mcpLevel, members *mcpMembers) (string, error) {
	s := &p.s
	var key string
	var e error
	switch level {
	case mcpRoot:
		if p.cwd == "" {
			key, e = s.quotedMatch("mcpServers")
		} else {
			key, e = s.quotedMatch("mcpServers", "projects")
		}
	case mcpProjects:
		key, e = s.quotedMatch(p.cwd)
	case mcpLocalProject:
		key, e = s.quotedMatch("mcpServers")
	case mcpServers:
		key, e = s.quoted(true)
	case mcpServerEntry:
		key, e = s.quotedMatch("command", "url", "httpUrl", "type", "args")
	}
	if e != nil {
		return "", e
	}
	if key != "" || level == mcpServers {
		if e = s.token(); e != nil {
			return "", e
		}
		if e = members.add(key); e != nil {
			return "", e
		}
	}
	return key, nil
}

// childLevel is the level of the object a key opens, or 0 when the key's value is not read.
func (p *mcpJSONParser) childLevel(level mcpLevel, key string) mcpLevel {
	switch {
	case (level == mcpRoot || level == mcpLocalProject) && key == "mcpServers":
		return mcpServers
	case p.cwd != "" && level == mcpRoot && key == "projects":
		return mcpProjects
	case level == mcpProjects && key == p.cwd:
		return mcpLocalProject
	case level == mcpServers:
		return mcpServerEntry
	}
	return 0
}

// member reads the value of key: a child object, a field of the server, or a subtree to skip.
func (p *mcpJSONParser) member(depth int, level mcpLevel, key string, server *mcpServer, fields *serverFields) error {
	if next := p.childLevel(level, key); next != 0 {
		return p.child(depth, next, key)
	}
	if level == mcpServerEntry && isServerField(key) {
		return p.serverField(key, server, fields)
	}
	return p.s.skipJSON(depth + 1)
}

// child reads the object a key opens. A server entry is kept; a folder's entry marks the servers read in it local.
func (p *mcpJSONParser) child(depth int, next mcpLevel, key string) error {
	b, e := p.s.peek()
	if e != nil {
		return e
	}
	if b != '{' {
		return errSyntax
	}
	child := mcpServer{Name: key, Transport: "unknown"}
	if next == mcpServerEntry && (!serverName(key) || len(p.out) >= 128) {
		return errLimit
	}
	start := len(p.out)
	if e = p.object(depth+1, next, &child); e != nil {
		return e
	}
	if next == mcpLocalProject {
		for i := start; i < len(p.out); i++ {
			p.out[i].Scope = "local"
		}
	}
	if next == mcpServerEntry {
		if child.Transport == "unknown" && child.Program != "" {
			child.Transport = "stdio"
		}
		if child.Transport != "stdio" {
			child.Program = ""
		}
		p.out = append(p.out, child)
	}
	return nil
}

// serverField reads one launch field of a server: the command's catalog id, the transport, or the argument count.
func (p *mcpJSONParser) serverField(key string, server *mcpServer, fields *serverFields) error {
	s := &p.s
	switch key {
	case "command":
		v, e := s.quoted(true)
		if e != nil {
			return e
		}
		fields.command = true
		server.Program = mcpProgram(v)
		if server.Transport == "unknown" {
			server.Transport = "stdio"
		}
	case "url", "httpUrl":
		b, e := s.peek()
		if e != nil || b != '"' {
			return errSyntax
		}
		if _, e = s.quoted(false); e != nil {
			return e
		}
		fields.url = true
		if server.Transport == "unknown" {
			server.Transport = "http"
		}
	case "type":
		v, e := s.quoted(true)
		if e != nil {
			return e
		}
		switch v {
		case "stdio", "http", "sse":
			server.Transport = v
		default:
			return errUnsupported
		}
	case "args":
		return p.arguments(server)
	}
	return nil
}

// arguments counts the elements of an args array without keeping them.
func (p *mcpJSONParser) arguments(server *mcpServer) error {
	s := &p.s
	if e := s.want('['); e != nil {
		return errSyntax
	}
	if e := s.space(); e != nil {
		return e
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	if b == ']' {
		return s.want(']')
	}
	for {
		if e = s.token(); e != nil {
			return e
		}
		if _, e = s.quoted(false); e != nil {
			return e
		}
		server.Arguments++
		if server.Arguments > 128 {
			return errLimit
		}
		if done, e := s.endOfEntry(']'); done || e != nil {
			return e
		}
	}
}
func collectMCP(ctx context.Context, home, cwd string, uid uint32, budget *contentBudget) mcpSnapshot {
	out := mcpSnapshot{}
	seenPaths := map[string]bool{}
	for _, src := range catalog.SettingsFiles() {
		base := home
		if src.Scope == "project" {
			base = cwd
		}
		path := filepath.Join(base, src.Path)
		if seenPaths[path] {
			continue
		}
		seenPaths[path] = true
		root, _, e := metadataPath(ctx, base, false)
		var servers []mcpServer
		if e == nil {
			e = readContent(ctx, root, src.Path, uid, budget, func(r io.Reader) error {
				var x error
				if src.Format == "json" {
					if src.Client == "claude" && src.Path == ".claude.json" {
						servers, x = parseMCPJSONForProject(ctx, r, cwd)
					} else {
						servers, x = parseMCPJSON(ctx, r)
					}
				} else {
					servers, x = parseMCPTOML(ctx, r)
				}
				return x
			})
			_ = root.Close()
		}
		out.Sources = append(out.Sources, projectSource(path, e))
		if e == nil {
			for _, s := range servers {
				out.Items = append(out.Items, mcpObservation{src.ID, path, src.Client, src.Scope, s})
			}
		}
	}
	return out
}

func mcpDetail(p mcpObservation) result.Config {
	program := result.Path(p.Server.Program)
	if p.Server.Scope != "" {
		p.Scope = p.Server.Scope
	}
	return result.Config{Path: result.Path(p.Path), Client: p.Client, Scope: p.Scope, Transport: p.Server.Transport, Program: program, Server: p.Server.Name, Arguments: p.Server.Arguments}
}
