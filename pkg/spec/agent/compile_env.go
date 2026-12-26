// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/policy/credshape"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// This file is the credential filter of a contract with no env.pass (ADR 0067, SEMANTICS §9): such a run passes the
// launcher's environment to the agent except the variables whose name or value looks like a credential
// (pkg/policy/credshape), unless env.keep names them. The runtime drops them (DropsCredential); compile names them
// in the secret-env warning, from names alone: WithEnviron keeps no value.

// EnvFilter is how a run of rt chooses the launcher's variables the agent inherits, as run_start's env_filter records
// it: record.EnvFilterPass under env.pass, record.EnvFilterWhole for a contract Tego generated
// (WithWholeEnvironment), record.EnvFilterCredentials otherwise.
func (rt *RuleTable) EnvFilter() string {
	switch {
	case rt.Env != nil:
		return record.EnvFilterPass
	case rt.EnvWhole:
		return record.EnvFilterWhole
	}
	return record.EnvFilterCredentials
}

// DropsCredential reports whether a run of rt leaves the launcher's variable name=value out of the agent's
// environment because it looks like a credential: only under record.EnvFilterCredentials, only for a name env.keep
// does not name, when credshape says the name or the value is one. A proxy variable's value is not checked: a proxy
// URL with a password is how the run reaches the network, and net.allow is matched on the proxy (SEMANTICS §5).
// env.deny and env.set apply to the variable whatever this says.
func (rt *RuleTable) DropsCredential(name, value string) bool {
	if rt.EnvFilter() != record.EnvFilterCredentials || slices.Contains(rt.EnvKeep, name) {
		return false
	}
	return credshape.Name(name) || (!proxyVars[strings.ToUpper(name)] && credshape.Value(value))
}

// EnvPass is how a run hands the agent one of the launcher's variables, known from its name alone. The values are
// ordered: a larger one passes the variable for every value a smaller one does, and more.
type EnvPass int

const (
	// EnvLeftOut is never handed on.
	EnvLeftOut EnvPass = iota
	// EnvUnlessCredentialValue is handed on unless its value has a credential's shape (DropsCredential).
	EnvUnlessCredentialValue
	// EnvWhateverValue is handed on whatever its value looks like.
	EnvWhateverValue
)

// PassesName says how a run of rt hands the agent the launcher's variable name, as a comparison of two tables must
// judge it (pkg/spec/agentdiff): env.deny removes it and the run sets every TEGO_* name itself; a pass list passes its
// names and env.keep's whatever their values; with no pass list a name env.keep names passes whatever its value, a name
// that marks a credential is left out, and any other name is left out when its value looks like a credential (a proxy
// variable's value is not checked). A generated contract passes every name whatever its value.
func (rt *RuleTable) PassesName(name string) EnvPass {
	switch {
	case slices.Contains(rt.Deny, name), strings.HasPrefix(name, RuntimeReservedPrefix):
		return EnvLeftOut
	case rt.Env != nil:
		if slices.Contains(rt.Env, name) || slices.Contains(rt.EnvKeep, name) {
			return EnvWhateverValue
		}
		return EnvLeftOut
	case rt.EnvWhole, slices.Contains(rt.EnvKeep, name):
		return EnvWhateverValue
	case credshape.Name(name):
		return EnvLeftOut
	case proxyVars[strings.ToUpper(name)]:
		return EnvWhateverValue
	}
	return EnvUnlessCredentialValue
}

// WithEnviron gives the environment the launcher inherits, as os.Environ lists it, for the secret-env warning.
// Only the names are kept, and of each value only whether it has a credential's shape: no value reaches the compiler,
// so none can reach a diagnostic or the table. Compile never reads the process environment itself; without this
// option the warning cannot fire.
func WithEnviron(environ []string) CompileOption {
	names := make([]string, 0, len(environ))
	variables := make([]string, 0, len(environ))
	var credentialValues []string
	for _, kv := range environ {
		name, value, variable := strings.Cut(kv, "=")
		if name != "" {
			names = append(names, name)
			if variable {
				variables = append(variables, name)
				if credshape.Value(value) {
					credentialValues = append(credentialValues, name)
				}
			}
		}
	}
	return func(o *compileOptions) {
		o.envNames, o.envVariableNames, o.envCredentialValues = names, variables, credentialValues
	}
}

// WithWholeEnvironment compiles a contract Tego generated (tego watch, tego adopt without --boundary): its run passes
// every variable of the launcher's, as its user has no rules to name one in env.keep (record.EnvFilterWhole).
func WithWholeEnvironment() CompileOption {
	return func(o *compileOptions) { o.wholeEnvironment = true }
}

// inheritedCredential reports whether the launcher's variable name would be dropped as a credential (DropsCredential),
// from the facts WithEnviron kept.
func (k *compiler) inheritedCredential(name string) bool {
	if k.rt.EnvFilter() != record.EnvFilterCredentials || slices.Contains(k.rt.EnvKeep, name) {
		return false
	}
	return credshape.Name(name) || (!proxyVars[strings.ToUpper(name)] && slices.Contains(k.o.envCredentialValues, name))
}

// secretEnv warns once when the run would leave out variables of the launcher's because they look like credentials:
// those env.deny does not remove anyway and env.set does not replace. The names come sorted, each once; values are
// never known here (WithEnviron). The agent's own key is often among them, so the warning is shown by tego run too.
func (k *compiler) secretEnv() {
	e := k.c.Env
	var names []string
	for _, n := range k.o.envVariableNames {
		reserved := strings.HasPrefix(n, RuntimeReservedPrefix) // never inherited, credential or not (runtime buildEnv)
		if _, set := e.Set[n]; set || reserved || slices.Contains(e.Deny, n) || !k.inheritedCredential(n) {
			continue
		}
		names = append(names, n)
	}
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	names = slices.Compact(names)
	k.ds.warnf(k.pos("env"), CodeSecretEnv, "%d variable(s) of yours look like credentials and are not passed to the agent: %s",
		len(names), strings.Join(names, ", ")).
		fix("name in env.keep each one the agent needs (its model key, for example)")
}

// ProjectDirToken in env.set values expands to the run's absolute working directory,
// the same base as relative filesystem entries. Other dollar expressions stay literal.
const ProjectDirToken = "${TEGO_PROJECT_DIR}"

// devShellSentinels are variables every dev shell sets and the nix-dev-shell preset passes: if the environment Tego was started
// with holds none of them, the shell's variables did not reach it.
var devShellSentinels = []string{"NIX_CFLAGS_COMPILE", "NIX_LDFLAGS", "PKG_CONFIG_PATH", "IN_NIX_SHELL"}

// devShellUnderSudo is the note on a contract that extends tego/nix-dev-shell when Tego was started through sudo (SUDO_UID in its
// environment) and none of the dev shell's variables is there: sudo clears the environment (env_reset) before it starts Tego,
// so the preset has nothing to pass, and a build in the run fails ("Package zlib was not found"). It is a WARNING, not a note:
// a plain `tego run` leaves notes out, and this is the one case where the run is about to fail for exactly this reason
// (NixOS row, round nineteen: the build failed with exit 127 and the run said nothing). Nothing is allowed or refused
// differently. It needs the launcher's environment (WithEnviron), and says nothing without it.
func (k *compiler) devShellUnderSudo() {
	if len(k.o.envNames) == 0 || !slices.Contains(k.o.envNames, "SUDO_UID") {
		return
	}
	extends := false
	for _, n := range k.c.Extends {
		if n == "tego/nix-dev-shell" || strings.HasPrefix(n, "tego/nix-dev-shell@") {
			extends = true
		}
	}
	if !extends {
		return
	}
	for _, s := range devShellSentinels {
		if slices.Contains(k.o.envNames, s) {
			return
		}
	}
	k.ds.warnf(k.pos("extends"), CodeDevShellSudo, "this run was started through sudo, which clears the environment (env_reset) before Tego sees it, so none of the dev shell's "+
		"variables is here and tego/nix-dev-shell passes nothing: a build in the run will not find the shell's libraries (\"Package zlib was not found\")").
		fix("start the run with sudo's -E option, which keeps the shell's variables (or name them in sudo's env_keep); docs/user/nixos.md, \"In a dev shell\"")
}
