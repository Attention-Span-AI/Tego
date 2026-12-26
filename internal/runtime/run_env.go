// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// forwarderVars are the base-URL variables every loopback capture source contributes, merged into the
// one map identity.Env installs last, immediately before execve (R7).
//
// The ordering this depends on already holds: the listeners are bound by the caller,
// before Run, so the URLs exist by step 6 where this is read; the child created in step 7 blocks on its
// ack; step 8 starts the sources, which is when the listeners begin accepting; and only then does
// run_start land and the ack release the child into execve. The agent therefore never sees a base URL
// whose socket is not both bound and served.
func (r *runner) forwarderVars() map[string]string {
	var out map[string]string
	for _, s := range r.allSources() {
		ls, ok := s.(source.LoopbackSource)
		if !ok {
			continue
		}
		for k, v := range ls.Vars() {
			if out == nil {
				out = make(map[string]string)
			}
			out[k] = v
		}
	}
	if r.codexHome != "" && out != nil {
		// Codex takes its base URL from the config.toml under CODEX_HOME, not from a variable;
		// the run's own holds the openai listener's URL.
		out[identity.EnvCodexHome] = r.codexHome
	}
	return out
}

// builtEnv is filterEnv's result: the environment, and the launcher's variables left out because they look like
// credentials (agent.RuleTable.DropsCredential), by name, sorted, each once.
type builtEnv struct {
	env     []string
	dropped []string
}

// buildEnv is the environment filterEnv builds.
func buildEnv(rt *agent.RuleTable, environ []string) []string {
	return filterEnv(rt, environ).env
}

// filterEnv resolves env.pass/keep/deny/set into the base the identity set is applied to (R3 steps 1-2):
// a nil pass-list inherits the launcher's environment less its runtime-reserved TEGO_* names (a pass list is cut
// of them at compile time) and less the variables that look like credentials env.keep does not name, a non-nil one
// keeps exactly its names and env.keep's, env.deny removes names in either case, and env.set is applied last. A
// variable env.deny removes or env.set replaces is not counted as dropped.
func filterEnv(rt *agent.RuleTable, environ []string) builtEnv {
	denied := make(map[string]bool, len(rt.Deny))
	for _, name := range rt.Deny {
		denied[name] = true
	}
	pass := map[string]bool(nil)
	if rt.Env != nil {
		pass = make(map[string]bool, len(rt.Env)+len(rt.EnvKeep))
		for _, name := range slices.Concat(rt.Env, rt.EnvKeep) {
			pass[name] = true
		}
	}
	var b builtEnv
	b.env = make([]string, 0, len(environ)+len(rt.Set))
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			// An entry with no '=' is not a variable and has no name to match a rule against; it
			// is carried through an inherited environment untouched and
			// dropped by an explicit pass-list, which names variables only.
			if pass == nil {
				b.env = append(b.env, kv)
			}
			continue
		}
		if denied[name] || (pass != nil && !pass[name]) || (pass == nil && strings.HasPrefix(name, agent.RuntimeReservedPrefix)) {
			continue
		}
		if rt.DropsCredential(name, value) {
			if _, set := rt.Set[name]; !set {
				b.dropped = append(b.dropped, name)
			}
			continue
		}
		b.env = append(b.env, kv)
	}
	// In name order, so the agent's environ is the same on every run.
	for _, name := range slices.Sorted(maps.Keys(rt.Set)) {
		if denied[name] {
			continue
		}
		b.env = setEnv(b.env, name, rt.Set[name])
	}
	slices.Sort(b.dropped)
	b.dropped = slices.Compact(b.dropped)
	return b
}

// recordedEnvDropped is run_start's env_dropped and env_dropped_more for the names filterEnv dropped: the names a record
// can hold, at most record.MaxEnvDropped, and the count of the rest. A name that is no variable name of the record's
// pattern is counted, never written: the launcher's environment can hold any bytes before the '='.
func recordedEnvDropped(dropped []string) ([]string, int) {
	var names []string
	more := 0
	for _, n := range dropped {
		if len(names) < record.MaxEnvDropped && record.IsEnvName(n) {
			names = append(names, n)
		} else {
			more++
		}
	}
	return names, more
}

// withNestedTegoNames sets, last, the TEGO_* names a tego started inside the run needs to read the same machine
// config as its launcher: TEGO_CONFIG when the launcher has one, and the launcher's test-hook names in a test build.
// It applies in both environment modes and replaces an env.set of the same name.
func withNestedTegoNames(env, launcher []string) []string {
	if cfg := lookupEnv(launcher, config.EnvConfigVar); cfg != "" {
		env = setEnv(env, config.EnvConfigVar, cfg)
	}
	for _, kv := range launcherTestNames(launcher) {
		name, value, _ := strings.Cut(kv, "=")
		env = setEnv(env, name, value)
	}
	return env
}

// withoutWindowsInterop removes WSL's launch hint after the contract and
// identity additions. The immutable socket refusal carries the boundary;
// env.pass and env.set cannot reintroduce this hint (ADR 0113).
func withoutWindowsInterop(tier backend.Tier, env []string) []string {
	if tier == backend.TierObserve {
		return env
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if name != "WSL_INTEROP" {
			out = append(out, entry)
		}
	}
	return out
}

// agentBaseEnv is the launcher's environment as the agent's account would have it (rootAccountEnv), the base
// buildEnv applies the contract to. Only a root launcher changes it, and only when passwd names both accounts.
func (r *runner) agentBaseEnv() []string {
	environ := r.environ()
	if os.Geteuid() != 0 {
		return environ
	}
	uid, _, err := dropTarget()
	if err != nil {
		return environ // childSpec refuses this run with that error
	}
	root, err := config.LookupPasswd(0)
	if err != nil {
		return environ
	}
	target, err := config.LookupPasswd(uid)
	if err != nil {
		return environ
	}
	return rootAccountEnv(environ, root, target)
}

// rootAccountEnv rewrites what names root's own account in a root launcher's environment to the account the agent
// runs as. sudo resets HOME, USER and LOGNAME to root's and tego drops the agent to the
// invoking user, so the agent was told a home it cannot enter, beside a contract whose ~ is that user's. A value that
// does not name root is the caller's choice and stays, and a name the launcher does not have stays absent. env.pass,
// env.deny and env.set apply afterwards, as to any launcher's environment.
func rootAccountEnv(environ []string, root, target *user.User) []string {
	out := slices.Clone(environ)
	for i, kv := range out {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch {
		case name == "HOME" && value == root.HomeDir && target.HomeDir != "":
			out[i] = name + "=" + target.HomeDir
		case (name == "USER" || name == "LOGNAME") && value == root.Username && target.Username != "":
			out[i] = name + "=" + target.Username
		}
	}
	return out
}

// guardedResolverEnv keeps glibc's paired A/AAAA lookups on individual sends when the model guard or a
// network gate refuses mutable IP datagram batches (ENOSYS). Modern glibc need
// not fall back from sendmmsg on ENOSYS. single-request is a resolver scheduling option, not a network grant:
// every send still passes the guard and the gate. Existing resolver options survive, including
// single-request-reopen; a run with neither, and observe, retain their environment. a
// gate's batches are refused whatever the capture mode, so a gated run with capture uprobe or off, or with
// no models[], had every getaddrinfo(AF_UNSPEC) fail (TestGatedResolverEnvIsSingleRequest).
func guardedResolverEnv(rt *agent.RuleTable, tier backend.Tier, env []string) []string {
	if tier == backend.TierObserve || (len(rt.GuardedModels()) == 0 && !rt.Gate.Has(gate.Net)) {
		return env
	}
	value := lookupEnv(env, "RES_OPTIONS")
	single := false
	for _, option := range strings.Fields(value) {
		if option == "single-request" || option == "single-request-reopen" {
			single = true
			break
		}
	}
	if !single {
		if value != "" {
			value += " "
		}
		value += "single-request"
	}
	return setEnv(slices.Clone(env), "RES_OPTIONS", value)
}

// setEnv replaces name in env, keeping the first entry's position and dropping any later entry of the same
// name (a reader that takes the last one, as Python's os.environ does, must see the value set), or appends it.
func setEnv(env []string, name, value string) []string {
	found := false
	out := env[:0]
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok && k == name {
			if found {
				continue
			}
			found = true
			kv = name + "=" + value
		}
		out = append(out, kv)
	}
	if !found {
		out = append(out, name+"="+value)
	}
	return out
}

// resolveCommand turns a bare command name into the path that will be execve'd: execve performs no
// PATH search, so the launcher must do it. The compiled table is consulted first, so the binary that runs is the one the
// contract's exec entry resolved to and the tier granted; only then the run's effective PATH. A name
// that resolves nowhere is passed through unchanged, which makes the kernel's own ENOENT the
// verdict and ends the run with reason=exec-failed and exit 127 (§6 case 8) instead of a launcher
// error that would read as tego's own failure.
func resolveCommand(rt *agent.RuleTable, cmd []string) []string {
	if len(cmd) == 0 || strings.Contains(cmd[0], "/") {
		return cmd
	}
	resolved := ""
	for _, e := range rt.Exec {
		// A rule derived from a wrapper (ADR 0174 D3) is no name the author wrote: `tego run bash` beside [sh, gh] runs
		// the PATH's bash, not gh's build bash.
		if !e.IsDir && e.Path != "" && e.Basename == cmd[0] && e.Derived == nil {
			resolved = e.Path
			break
		}
	}
	if resolved == "" {
		resolved = lookPath(rt.PATH, cmd[0])
	}
	if resolved == "" {
		return cmd
	}
	out := slices.Clone(cmd)
	out[0] = resolved
	return out
}

// lookPath returns the first executable named name in the colon-separated list, or "".
func lookPath(path, name string) string {
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		return candidate
	}
	return ""
}
