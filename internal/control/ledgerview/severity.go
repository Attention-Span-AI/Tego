// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"path"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Severity ranks a refusal group or a secret touch for the dashboard: High first, Routine folded away. It is read
// from where the action happened (a secret, the agent's own folders, elsewhere) and what it was (a read, a
// program, a connection), never from how often it happened.
type Severity int

const (
	SevRoutine Severity = iota // system lookups, route probes, standard devices: folded away
	SevLow                     // the run's agent reading its own files, or writing its own caches and state
	SevMedium                  // another program, a change outside the project or in an agent's folder, another agent's files
	SevHigh                    // a secret, a connection the policy does not allow, a program that reaches out, a change to what runs code later
)

func (s Severity) String() string {
	return [...]string{"Routine", "Low", "Medium", "High"}[s]
}

// Channel is the policy channel a group's class belongs to, as the Rules page groups its rules.
func Channel(class string) string {
	switch class {
	case "net":
		return "Network"
	case "exec":
		return "Programs"
	}
	return "Files"
}

// agentFolder is the agent whose folder p is in, "" for none, and whether that is a state folder. The folders are
// the known names of agentknow, the project's .tego/<agent> among them, not the run's CLAUDE_CONFIG_DIR or CODEX_HOME:
// any other folder set that way is nobody's.
func agentFolder(p string) (agent string, state bool) { return agentknow.FolderOf(p) }

// AgentOwn reports whether p is in the folders of agent (CommandAgent); another agent's folder is not its own.
func AgentOwn(agent, p string) bool {
	owner, _ := agentFolder(p)
	return owner != "" && owner == agent
}

// CommandAgent says which known agent (agentknow) a command starts, "" for any other: its program, past env's
// assignments and flags and past the runtime that starts it. argv is the command as recorded, one element per
// argument, so a program whose path holds a space is still one word (a run reads its own through Run.CommandAgent).
func CommandAgent(argv []string) string {
	for _, w := range argv {
		switch path.Base(w) {
		case "env", "node", "npx", "bun":
			continue
		}
		if strings.Contains(w, "=") || strings.HasPrefix(w, "-") {
			continue
		}
		return agentknow.InCommand(w)
	}
	return ""
}

// writeReasons are the refusals that say a file would change, for a refused line no action line stands beside.
var writeReasons = map[string]bool{string(record.ReasonWriteOutsideContract): true, string(record.ReasonDeleteOutsideContract): true,
	string(record.ReasonRenameOutsideContract): true, string(record.ReasonMkdirOutsideContract): true}

// writesFile reports whether a refused line would have changed a file.
func writesFile(e *Event) bool {
	if e.Kind == string(record.KindFS) {
		return e.Op != "read"
	}
	return e.write || writeReasons[e.Reason]
}

// reachOut are programs whose job is to reach another machine: refused, they are the attempt itself.
var reachOut = map[string]bool{"ssh": true, "scp": true, "sftp": true, "curl": true, "wget": true, "nc": true,
	"ncat": true, "netcat": true, "socat": true, "telnet": true, "ftp": true, "rsync": true}

// startupFiles are files that run code later, outside the agent: shell startup files and git hooks.
var startupFiles = []string{"/.bashrc", "/.bash_profile", "/.profile", "/.zshrc", "/.zprofile", "/.zshenv",
	"/.config/autostart/", "/.git/hooks/"}

func startupFile(p string) bool {
	for _, s := range startupFiles {
		if strings.Contains(p+"/", s) {
			return true
		}
	}
	return false
}

// laterFiles are the rest of what a write can turn into code that runs later, outside the run: what the engine's
// built-in deny_write set holds for that reason (agent.BuiltInDenyWriteNames: harness and editor settings, a shell's
// other startup files, git's config and the files that point git at its directory or decide where it finds one; the
// hooks folders a core.hooksPath most often names; and the skills, plugins and override instructions Pi and Codex both
// load). Each is whole path segments, so settings.json elsewhere is not one. An agent's own settings, hooks and
// commands are agentknow's; its caches and state are not, since it writes those itself on every run. A name the set
// gains that this list, startupFiles and agentknow leave out fails TestLaterFilesHoldTheEngineSet.
var laterFiles = []string{
	"/.vscode/settings.json/", "/.vscode/tasks.json/", "/.vscode/launch.json/", "/.vscode/mcp.json/",
	"/.bash_login/", "/.zlogin/", "/.config/fish/config.fish/",
	"/.gitconfig/", "/.config/git/config/", "/.git/config/", "/.git/config.worktree/", "/.git/commondir/", "/HEAD/", "/.husky/", "/.githooks/",
	"/.config/systemd/user/", "/.config/systemd/user.control/", "/.config/systemd/user.conf/", "/.config/systemd/user.conf.d/",
	"/.local/share/systemd/user/", "/.config/environment.d/",
	"/.agents/skills/", "/.agents/plugins/", "/AGENTS.override.md/",
}

// RunsLater reports whether a change to the file target names would run code later, outside the run: target as a
// line holds it, a path relative or absolute, or a rename's two. Severity reads this for a refused write only, since
// reading such a file runs nothing.
func RunsLater(target string) bool {
	for _, p := range paths(target) {
		p = "/" + path.Clean(p) + "/"
		for _, s := range laterFiles {
			if strings.Contains(p, s) {
				return true
			}
		}
		// A repository's .git itself (a file or a symlink the set holds) names the git directory whose hooks git runs;
		// a write beneath a .git directory is git's own, except to the hooks and configs named above.
		if strings.HasSuffix(p, "/.git/") || startupFile(p) || agentknow.RunsLater(p) || inOtherGitDir(p) {
			return true
		}
	}
	return false
}

// inOtherGitDir reports whether p, cleaned and wrapped in slashes, is a hook or a config of a git directory the
// lists above do not name: a submodule's (.git/modules/<name>), a linked worktree's (.git/worktrees/<name>) or a bare
// repository named <name>.git. A path says no more than that: a bare repository under another name, and a git
// directory a .git file points at elsewhere, read as ordinary folders.
func inOtherGitDir(p string) bool {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	// Every such segment: a checkout folder named <name>.git holds its own .git.
next:
	for i, s := range segs {
		if !strings.HasSuffix(s, ".git") {
			continue
		}
		rest := segs[i+1:]
		switch {
		case len(rest) > 2 && (rest[0] == "modules" || rest[0] == "worktrees"):
			// Past the module's or worktree's own name, which for a submodule is a path of any depth. A ref may be
			// called config or hooks, and git writes it on every fetch.
			rest = rest[2:]
			for j := range rest {
				if j+1 < len(rest) && rest[j] == "refs" && (rest[j+1] == "heads" || rest[j+1] == "remotes" || rest[j+1] == "tags") {
					continue next
				}
			}
			for j := range rest {
				if gitHook(rest[j:]) {
					return true
				}
			}
			if gitDirConfig(rest[len(rest)-1]) {
				return true
			}
		case s == ".git" || len(rest) == 0: // a repository's own .git is in laterFiles
		case gitHook(rest) || len(rest) == 1 && gitDirConfig(rest[0]):
			return true
		}
	}
	return false
}

// hookNames are the names git runs a hook under (githooks(5)).
var hookNames = []string{
	"applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg",
	"commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "pre-receive", "update",
	"proc-receive", "post-receive", "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc",
	"post-rewrite", "sendemail-validate", "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist",
	"p4-post-changelist", "p4-pre-submit", "post-index-change",
}

// gitHook reports whether segs begins with a git directory's hooks folder alone, or with a hook in it: a hook's name,
// its sample or its ".d" folder. A folder named hooks in a submodule's path, or in a checkout named <name>.git, holds
// other names.
func gitHook(segs []string) bool {
	if segs[0] != "hooks" {
		return false
	}
	if len(segs) == 1 {
		return true
	}
	name, ext, _ := strings.Cut(segs[1], ".")
	return slices.Contains(hookNames, name) && (ext == "" || ext == "sample" || ext == "d")
}

// gitDirConfig reports whether name is a file of a git directory that names what git runs, or where it looks for it.
func gitDirConfig(name string) bool {
	return name == "config" || name == "config.worktree" || name == "commondir"
}

// SevRule is a person's own severity rule (the dashboard's Severity page): a blocked action in Channel ("" for any)
// whose subject (path, program or host) or rule contains Match gets Severity, in place of the built-in rules. Routine
// stays routine, and a secret touch is never lowered (groupSeverity, secretSeverity). The rules come with a run's
// Sensitive, first match first.
type SevRule struct {
	Channel, Match string
	Severity       Severity
}

// ParseSeverity reads "High", "Medium" or "Low" (any case); false for anything else.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return SevHigh, true
	case "medium":
		return SevMedium, true
	case "low":
		return SevLow, true
	}
	return SevRoutine, false
}

// ownSeverity is the first of rules that matches an action in channel on subject or under rule.
func ownSeverity(rules []SevRule, channel, subject, rule string) (Severity, bool) {
	for _, r := range rules {
		if (r.Channel == "" || r.Channel == channel) && r.Match != "" && (strings.Contains(subject, r.Match) || strings.Contains(rule, r.Match)) {
			return r.Severity, true
		}
	}
	return 0, false
}

// groupSeverity is a refusal group's severity (classify must have run): the person's rules over the built-in ones,
// except that routine stays routine and a secret touch, or a send next to one, is never lowered.
func groupSeverity(g *Group, agent string, rules []SevRule) Severity {
	if g.Background {
		return SevRoutine
	}
	v := builtinSeverity(g, agent)
	if own, ok := ownSeverity(rules, Channel(g.Class), g.Subject, g.Rule); ok && (own > v || !(g.Secret || g.NearSecret)) {
		return own
	}
	return v
}

// builtinSeverity is a refusal group's severity by place and operation; agent is the run's (CommandAgent).
func builtinSeverity(g *Group, agent string) Severity {
	switch {
	case g.Secret || g.NearSecret:
		return SevHigh
	case g.Class == "net" && (g.Subject == "netlink" || strings.HasPrefix(g.Subject, "family(")):
		return SevLow // a netlink or other non-IP socket: the system's own network information
	case g.Class == "net":
		return SevHigh
	case g.Class == "exec" && reachOut[path.Base(g.Subject)]:
		return SevHigh
	case g.Class == "fs" && startupFile(g.Subject):
		return SevHigh
	case g.Class == "fs" && g.Write && (g.to != "" || RunsLater(g.Subject)):
		return SevHigh // any agent's, its own too: a hook in its settings runs as a line in .bashrc does
	case g.Class == "fs":
		if owner, state := agentFolder(g.Subject); owner != "" && owner == agent && (!g.Write || state) {
			return SevLow // reading its own files, or writing its own caches
		}
	}
	return SevMedium
}

// secretSeverity is a secret touch's severity: the run's agent's own login and settings are Low unless a send
// followed. A person's rule can raise it, never lower it.
func secretSeverity(st *SecretTouch, agent string, rules []SevRule) Severity {
	v := SevHigh
	if AgentOwn(agent, st.Path) && !st.NearSend {
		v = SevLow
	}
	if own, ok := ownSeverity(rules, "Files", st.Path, st.Rule); ok && own > v {
		return own
	}
	return v
}
