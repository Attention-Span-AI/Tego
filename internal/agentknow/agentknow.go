// SPDX-License-Identifier: AGPL-3.0-only

package agentknow

import (
	"slices"
	"strings"
)

// ProjectToken stands in an Env value for the project folder.
const ProjectToken = "{project}"

// Folder is a path segment an agent keeps its own files under, written with a leading slash. A config folder steers
// the agent at its next start, so a change there is no routine write; a state folder (State) holds only what the
// agent writes for itself.
type Folder struct {
	Dir   string
	State bool
}

// Entry is one grant a run of the agent needs, with the reason a person reads beside it.
type Entry struct{ Value, Why string }

// Needs is what a run of an agent needs under restrictive presets. Its own folder in the project replaces the home's
// one: Own names it (".tego/<Own>/") and OwnEnv is the variable that points the agent there. An Env value may hold
// ProjectToken, which the reader replaces by the project folder's token.
type Needs struct {
	Own, OwnEnv, OwnWhy string
	// HomeFolder is the home's folder the own one replaces, with a leading slash: what the agent keeps and loads there, by
	// the names of Logins and RunsLater, it keeps and loads in its own one (atHome).
	HomeFolder         string
	Writes, Hosts, Env []Entry
	Pass               []Entry
	// SetupOwnWhy and SetupPass replace OwnWhy and Pass when `tego setup` chose the agent by name (its credentials
	// differ there).
	SetupOwnWhy string
	SetupPass   []Entry
	// Held are the places of its own folder the agent loads at its next start, which a run may not change: the rules
	// Tego writes name each in fs.deny_write, and Tego makes each that is not there, so that the agent reads what Text
	// says.
	Held []Held
	// HeldNote says beside those entries what the person does in place of the agent, a line each.
	HeldNote []string
}

// Held is one such place. Name is relative to the own folder, a folder's with a slash at its end; Text is what a file
// holds when Tego makes it, chosen so that the agent reads it as if it were not there. Before are the names beside it
// the agent reads only while this one is not there.
type Held struct {
	Name, Text, Why string
	Before          []string
}

// Folder reports whether the place is a folder.
func (h Held) Folder() bool { return strings.HasSuffix(h.Name, "/") }

// OwnFolder is the agent's own folder in a project, relative to it, with no slash at its end.
func (n *Needs) OwnFolder() string { return ".tego/" + n.Own }

// HeldAt is the agent and its held place at rel, a cleaned path relative to the project, nil and false for any other.
func HeldAt(rel string) (*Agent, Held, bool) {
	for i := range Agents {
		n := Agents[i].Needs
		if n == nil {
			continue
		}
		name, ok := strings.CutPrefix(rel, n.OwnFolder()+"/")
		if !ok {
			continue
		}
		for _, h := range n.Held {
			if strings.TrimSuffix(h.Name, "/") == name {
				return &Agents[i], h, true
			}
		}
	}
	return nil, Held{}, false
}

// MadeAtStart reports whether path is a held place of an agent's own folder in the project cwd, which a run that names
// it in fs.deny_write makes when it is not there: a check made before that run does not call it missing.
func MadeAtStart(cwd, path string) bool {
	rel, ok := strings.CutPrefix(path, strings.TrimSuffix(cwd, "/")+"/")
	if !ok {
		return false
	}
	_, _, held := HeldAt(rel)
	return held
}

// Agent is what is known about one agent. Name is the program's name as a command starts it.
type Agent struct {
	Name, Display string
	// Packages are the folder names of the agent's node package, for a command that starts it as `node <entry point>`:
	// InCommand finds a short name by them, since two letters are part of many other programs' names.
	Packages []string
	// Harness is the contract's harness: value for the agents an adapter provisions, "" for the rest.
	Harness string
	Folders []Folder
	// Logins are file endings that hold the agent's sign-in.
	Logins []string
	// RunsLater are paths, as whole segments, whose change makes the agent (or its editor) run code later: its
	// settings, hooks and commands. A folder of the agent's that is not listed (caches, sessions) runs nothing.
	RunsLater []string
	Needs     *Needs
	// GoOn are the words after the program's name that start it on its last session in the same folder, as its own
	// pages give them. Sessions are the folders, as parts of the home's path, it saves a session in as a .jsonl file.
	GoOn     string
	Sessions []string
	// KeptLogins are the ways to sign the agent in whose login it keeps in a folder of its own outside every project.
	KeptLogins []KeptLogin
	// SignInHosts are the host:port only the agent's sign-in uses, and SignInCommand what signs it in before a run.
	// Filled only where a file of this repository, or the agent's own page or source, shows the host.
	SignInHosts   []string
	SignInCommand string
	// SignInPorts are the ports of this computer its sign-in listens on for the browser's answer.
	SignInPorts []uint16
	// Private are what the agent keeps in the home for the person's own use, relative to it, a folder's with a slash at
	// its end. Rules with a kept login leave those that are there unreadable; the built-in list has the login itself.
	Private []string
}

// KeptLogin is one way to sign an agent in with a folder of its own under Tego's data folder, never the one the person
// uses in the home. `tego setup` makes the folder, and the rules it writes let the agent write there: it renews the
// login itself.
type KeptLogin struct {
	ID     string
	Folder string // relative to the home, with no slash at its end
	File   string // the login's file in Folder
	// SignIn are the words after the program's name that sign in, outside a run. Nil when the agent asks at its own first
	// start and that works under the rules.
	SignIn []string
	// SignInElsewhere sign in where no browser can reach this computer, and ElsewhereNote says what that needs.
	SignInElsewhere []string
	ElsewhereNote   string
	Hosts           []Entry // the agent's model with this login, and what renews the login
	// Held are the places in Folder the agent loads at its next start and never writes itself: the rules leave them
	// unwritable, since every project's runs share the folder.
	Held []Entry
}

// KeptAt is the kept login whose file is rel, a path under the home, nil for none.
func KeptAt(rel string) *KeptLogin {
	for i := range Agents {
		for j := range Agents[i].KeptLogins {
			if k := &Agents[i].KeptLogins[j]; rel == k.Folder+"/"+k.File {
				return k
			}
		}
	}
	return nil
}

// Kept is a's kept login of that ID, nil for none.
func (a *Agent) Kept(id string) *KeptLogin {
	if a == nil {
		return nil
	}
	for i := range a.KeptLogins {
		if a.KeptLogins[i].ID == id {
			return &a.KeptLogins[i]
		}
	}
	return nil
}

// codexPlanHosts are what Codex reaches when it is signed in with a ChatGPT plan: its model is not on api.openai.com.
var codexPlanHosts = []Entry{
	{"chatgpt.com:443", "Codex's model (ChatGPT sign-in)"}, {"auth.openai.com:443", "Codex's sign-in"},
}

// codexKeptHeld are what Codex only reads in its folder. It writes its settings, skills and saved approvals there itself.
var codexKeptHeld = []Entry{
	{"AGENTS.md", "instructions Codex reads in every project"},
	{"AGENTS.override.md", "instructions Codex reads in place of AGENTS.md"},
	{"agents/", "helper agents that replace Codex's own"},
	{".env", "variables Codex starts with"},
	{"hooks.json", "commands Codex starts by itself"}, {"hooks/", "commands Codex starts by itself"},
}

// SavedSession reports whether the file at p, in the home's folder or in the project's one, is a session a saves.
func (a *Agent) SavedSession(p string) bool {
	p = atHome(p)
	return strings.HasSuffix(p, ".jsonl") && slices.ContainsFunc(a.Sessions, func(dir string) bool { return strings.Contains(p, dir) })
}

// Agents is every agent the table knows.
var Agents = []Agent{
	{
		Name: "claude", Display: "Claude Code", Harness: "claude-code",
		GoOn: "--continue", Sessions: []string{"/.claude/projects/", "/.claude-state/projects/"},
		Folders: []Folder{
			{"/.claude/", false}, {"/.claude.json/", false}, {"/.claude-state/", false}, {"/.config/claude/", false},
			{"/.cache/claude", true}, {"/.local/state/claude/", true},
			// The Claude Code executable that runs next lives here, so it is no state folder.
			{"/.local/share/claude/", false},
		},
		Logins: []string{"/.claude/.credentials.json", "/.claude-state/.credentials.json"},
		RunsLater: []string{
			"/.claude/settings.json/", "/.claude/settings.local.json/", "/.claude.json/", "/.mcp.json/",
			"/.config/claude/settings.json/", "/.config/claude/settings.local.json/",
			"/.claude-state/settings.json/", "/.claude-state/settings.local.json/",
			"/.claude/hooks/", "/.claude/commands/", "/.claude/agents/", "/.claude/skills/",
		},
		Needs: &Needs{
			Own: "claude", OwnEnv: "CLAUDE_CONFIG_DIR", HomeFolder: "/.claude", OwnWhy: "Claude Code's own folder: its login, settings and sessions",
			Env: []Entry{
				{"XDG_RUNTIME_DIR=%R", "private per-run session sockets; launch checks Claude's 103-byte path budget"},
				// Claude Code keeps the lock files of its installed version under the XDG state folder; left at
				// ~/.local/state, every run is refused actions there before it does anything it was asked for.
				{"XDG_STATE_HOME=" + ProjectToken + "/.tego/claude/xdg-state", "its version lock files stay in its own folder, not in ~/.local/state"},
				{"DISABLE_AUTOUPDATER=1", "no self-update inside the run"},
				{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "no optional network calls"},
			},
			Writes: []Entry{
				{"/dev/null", "its Bash tool redirects into it"},
				{"/dev/tty", "the full-screen interface draws there"},
			},
			Hosts: []Entry{{"api.anthropic.com:443", "Claude Code's model"}},
			Pass: []Entry{
				{"CLAUDE_CODE_OAUTH_TOKEN", "Claude Code's login (claude setup-token)"},
				{"ANTHROPIC_API_KEY", "or an API key"},
			},
		},
		// Both of its sign-ins get their token there: code.claude.com/docs/en/network-config, read on 2026-12-25.
		SignInHosts: []string{"platform.claude.com:443"}, SignInCommand: "tego setup",
	},
	{
		Name: "codex", Display: "Codex", Harness: "codex",
		GoOn: "resume --last", Sessions: []string{"/.codex/sessions/"},
		Folders: []Folder{{"/.codex/", false}, {"/.cache/codex", true}},
		Logins:  []string{"/.codex/auth.json"},
		RunsLater: []string{
			"/.codex/config.toml/", "/.codex/hooks.json/", "/.codex/hooks/", "/.codex/rules/", "/.codex/skills/",
		},
		Needs: &Needs{
			Own: "codex", OwnEnv: "CODEX_HOME", HomeFolder: "/.codex", OwnWhy: "Codex's own folder: its login and settings",
			SetupOwnWhy: "Codex config source; the forwarder creates the writable home for each run",
			Writes: []Entry{
				{"/dev/null", "its tools redirect into it"}, {"/dev/tty", "the full-screen interface draws there"},
				{"/dev/ptmx", "Codex runs each command in a pseudo-terminal"}, {"/dev/pts/", "the same pseudo-terminals"},
			},
			Hosts:     codexPlanHosts,
			Pass:      []Entry{{"OPENAI_API_KEY", "Codex with an API key"}},
			SetupPass: []Entry{{"CODEX_API_KEY", "Codex exec with an API key"}},
		},
		// One folder each: Codex uses the login its folder holds, and each kind has hosts of its own. Its full-screen
		// program reads no key from a variable; it asks for one on its first screen (test/poc/interactive-codex).
		KeptLogins: []KeptLogin{
			{ID: "chatgpt", Folder: ".local/share/tego/codex-chatgpt", File: "auth.json", Hosts: codexPlanHosts, Held: codexKeptHeld,
				SignIn: []string{"login"}, SignInElsewhere: []string{"login", "--device-auth"},
				ElsewhereNote: "This needs device code login, which you turn on in ChatGPT's security settings."},
			{ID: "api-key", Folder: ".local/share/tego/codex-api-key", File: "auth.json", Held: codexKeptHeld,
				Hosts: []Entry{{"api.openai.com:443", "Codex's model (OpenAI API key)"}}},
		},
		SignInHosts: []string{"auth.openai.com:443"}, SignInCommand: "tego setup", SignInPorts: []uint16{1455, 1457},
		// Not the folder as a whole: Codex's installation may be in it.
		Private: []string{".codex/history.jsonl", ".codex/sessions/", ".codex/config.toml"},
	},
	{
		// nixpkgs' package keeps the program under the name of Pi's repository.
		Name: "pi", Display: "Pi", Harness: "pi", Packages: []string{"pi-coding-agent", "pi-monorepo"},
		GoOn: "--continue", Sessions: []string{"/.pi/agent/sessions/"},
		// Its sessions are the one part of ~/.pi/agent that only holds what Pi writes for itself; the rest is settings,
		// extensions, installed packages and, as its installer lays it out, the Pi program that runs next. A project's
		// .pi is settings.
		Folders: []Folder{{"/.pi/agent/sessions/", true}, {"/.pi/", false}},
		Logins:  []string{"/.pi/agent/auth.json", "/.pi/agent/mcp-auth.json"},
		// Pi loads the files of an extensions folder into its own process and starts the servers of mcp.json; settings
		// name packages, a shell and commands; models.json and auth.json may hold a `!command` Pi runs for a key;
		// trust.json decides whether a project's extensions load.
		RunsLater: []string{
			"/.pi/settings.json/", "/.pi/mcp.json/", "/.pi/extensions/", "/.pi/skills/", "/.pi/prompts/", "/.pi/npm/", "/.pi/git/",
			"/.pi/agent/settings.json/", "/.pi/agent/mcp.json/", "/.pi/agent/models.json/", "/.pi/agent/auth.json/",
			"/.pi/agent/trust.json/", "/.pi/agent/extensions/", "/.pi/agent/skills/", "/.pi/agent/prompts/",
			"/.pi/agent/bin/", "/.pi/agent/install/", "/.pi/agent/npm/", "/.pi/agent/git/",
		},
		Needs: &Needs{
			Own: "pi", OwnEnv: "PI_CODING_AGENT_DIR", HomeFolder: "/.pi/agent", OwnWhy: "Pi's own folder: its settings, sessions and saved sign-ins",
			Env: []Entry{
				{"PI_OFFLINE=1", "no version check, catalog refresh or download of search tools at start"},
			},
			Writes: []Entry{
				{"/dev/null", "its shell tool redirects into it"},
				{"/dev/tty", "the full-screen interface draws there"},
				// Node opens the terminal it was started on again, by its /dev/pts name, for each of its three streams.
				{"/dev/pts/", "Node opens its own terminal again by this name"},
			},
			Hosts: []Entry{
				{"api.anthropic.com:443", "Pi's model with an Anthropic key or token"},
				{"api.openai.com:443", "Pi's model with an OpenAI key"},
			},
			Pass: []Entry{
				{"ANTHROPIC_API_KEY", "Pi with an Anthropic API key"},
				{"ANTHROPIC_OAUTH_TOKEN", "or a Claude subscription token (claude setup-token); Pi says its use may be billed as extra usage"},
				{"OPENAI_API_KEY", "or an OpenAI API key"},
			},
			// The rules setup writes for Pi by name route Anthropic's model alone, so an env.pass list there names its
			// two sign-ins alone; env.keep names every variable Pi reads (SignIns).
			SetupOwnWhy: "Pi's own folder: its settings, sessions and saved sign-ins",
			SetupPass: []Entry{
				{"ANTHROPIC_API_KEY", "Pi with an Anthropic API key"},
				{"ANTHROPIC_OAUTH_TOKEN", "or a Claude subscription token (claude setup-token); Pi says its use may be billed as extra usage"},
			},
			// Left open: sessions/ and models-store.json, which Pi writes itself; mcp-auth.json, tokens Pi sends to the
			// servers mcp.json (held) names and runs nothing from; the lock folders Pi makes beside a file it reads.
			Held: []Held{
				{Name: "extensions/", Why: "Pi runs each inside itself"},
				{Name: "skills/", Why: "named to the model, which follows them"},
				{Name: "prompts/", Why: "slash commands"},
				{Name: "themes/", Why: "the interface's colours"},
				{Name: "bin/", Why: "searched for rg and fd before PATH"},
				{Name: "npm/", Why: "installed packages"},
				{Name: "git/", Why: "installed packages"},
				// Pi's interface writes its version into a file that has none, or an older one, at every start, to show
				// what is new after an update. No release passes this one, so it has nothing to write, or to be refused.
				{Name: "settings.json", Text: "{\"lastChangelogVersion\": \"999.0.0\"}\n", Why: "names packages, the shell and other folders to load"},
				{Name: "models.json", Text: "{\"providers\": {}}\n", Why: "model addresses and keys; a key may be a command"},
				{Name: "auth.json", Text: "{}\n", Why: "saved sign-ins; a key may be a command"},
				{Name: "mcp.json", Text: "{}\n", Why: "tool servers Pi starts"},
				{Name: "trust.json", Text: "{}\n", Why: "whether a project's own extensions load"},
				{Name: "keybindings.json", Text: "{}\n", Why: "the interface's keys"},
				// Pi reads the first of these five names that is there.
				{Name: "AGENTS.override.md", Why: "instructions for every session, read before AGENTS.md and CLAUDE.md",
					Before: []string{"AGENTS.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD"}},
				{Name: "SYSTEM.md", Why: "replaces Pi's system prompt; empty leaves it"},
				{Name: "APPEND_SYSTEM.md", Why: "added to Pi's system prompt"},
			},
			HeldNote: []string{
				"So /login and a changed setting are not saved inside a run. Sign in with one of the variables below, or between",
				"runs, in this folder: PI_CODING_AGENT_DIR=\"$PWD/.tego/pi\" pi  and then /login. Edit the files between runs too.",
			},
		},
		// Its sign-in to a Claude plan: packages/ai/src/auth/oauth/anthropic.ts of Pi's repository, read on 2026-12-25.
		SignInHosts: []string{"platform.claude.com:443"}, SignInCommand: "tego setup", SignInPorts: []uint16{53692},
	},
	{
		Name: "cursor", Display: "Cursor",
		RunsLater: []string{"/.cursor/mcp.json/", "/.cursor/hooks.json/", "/.cursor/hooks/"},
	},
	{
		Name: "gemini", Display: "Gemini",
		RunsLater: []string{"/.gemini/settings.json/", "/.gemini/commands/", "/.gemini/extensions/"},
	},
}

// ByProgram is the agent a program's name is, nil for none.
func ByProgram(name string) *Agent {
	for i := range Agents {
		if Agents[i].Name == name {
			return &Agents[i]
		}
	}
	return nil
}

// SignIns are the variables a program's agent signs in with, every one it reads (Pass, then what SetupPass adds), each
// once: the names env.keep lists so a run, which leaves out what looks like a credential, still hands the agent its own
// key. Nil for a program the table does not know.
func SignIns(program string) []Entry {
	a := ByProgram(program)
	if a == nil || a.Needs == nil {
		return nil
	}
	list := slices.Clone(a.Needs.Pass)
	for _, e := range a.Needs.SetupPass {
		if !slices.ContainsFunc(list, func(have Entry) bool { return have.Value == e.Value }) {
			list = append(list, e)
		}
	}
	return list
}

// FolderOf is the agent whose folder p is in, "" for none, and whether that is a state folder. The folder Tego gives
// an agent in the project (Needs.Own) is the agent's as the home's one is; it holds settings too, so it is no state folder.
func FolderOf(p string) (agent string, state bool) {
	p += "/"
	for _, a := range Agents {
		for _, f := range a.Folders {
			if strings.Contains(p, f.Dir) {
				return a.Name, f.State
			}
		}
		if a.Needs != nil && a.Needs.Own != "" && strings.Contains(p, "/.tego/"+a.Needs.Own+"/") {
			return a.Name, false
		}
		for _, k := range a.KeptLogins {
			if strings.Contains(p, "/"+k.Folder+"/") {
				return a.Name, false
			}
		}
	}
	return "", false
}

// atHome is p with the folder Tego gives an agent, in a project or for a kept login, written as the home's one it
// replaces, p itself where there is none, so what the table says of the one is said of the other.
func atHome(p string) string {
	for _, a := range Agents {
		n := a.Needs
		if n == nil || n.HomeFolder == "" {
			continue
		}
		own := []string{n.OwnFolder()}
		for _, k := range a.KeptLogins {
			own = append(own, k.Folder)
		}
		for _, folder := range own {
			if before, after, ok := strings.Cut(p, "/"+folder+"/"); ok {
				return before + n.HomeFolder + "/" + after
			}
		}
	}
	return p
}

// RunsLater reports whether p, a cleaned path wrapped in slashes ("/" + path + "/"), holds a file or folder that
// one of the agents runs code from later, in its home's folder or in the project's one.
func RunsLater(p string) bool {
	p = atHome(p)
	for _, a := range Agents {
		for _, s := range a.RunsLater {
			if strings.Contains(p, s) {
				return true
			}
		}
	}
	return false
}

// LoginKind says whose sign-in the file at p is, "" when it is no agent's.
func LoginKind(p string) string {
	p = atHome(p)
	for _, a := range Agents {
		for _, l := range a.Logins {
			if strings.HasSuffix(p, l) {
				return a.Display + "'s login"
			}
		}
	}
	return ""
}

// shortName is the length under which an agent's name is matched whole: "pi" is part of pip, copilot and api.
const shortName = 4

// InCommand is the agent a command word names, "" for none: the word contains the agent's name, or, for a name under
// shortName letters, the word's last path element is the name or the word holds the agent's node package as a path
// element (its entry point, which `node` starts).
func InCommand(word string) string {
	for _, a := range Agents {
		switch {
		case len(a.Name) >= shortName:
			if strings.Contains(word, a.Name) {
				return a.Name
			}
		case word == a.Name, strings.HasSuffix(word, "/"+a.Name),
			slices.ContainsFunc(a.Packages, func(name string) bool { return strings.Contains(word, "/"+name+"/") }):
			return a.Name
		}
	}
	return ""
}
