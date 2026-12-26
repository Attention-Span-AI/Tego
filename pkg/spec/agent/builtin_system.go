// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// builtInDenySystem is the part of the built-in deny_read list that is not under the home directory: places a secret
// manager of the system writes its decrypted secrets to. A row is an absolute path, and it is compiled only when the
// place exists when the contract is compiled (existingSystemRows): a machine without the place gets no rule, no
// absent-row enumeration and no cost, so the compiled table of such a machine is the one it had before the rows were
// added. The absent-row mechanism (RuleTable.AbsentDenyRead) is never used for them: it enumerates the directory a
// missing name would appear in, here /run or /var/lib, on every run of every machine.
//
// The rows, each from the tool's own documentation (docs/spec/builtin-deny-read.md cites them):
//
//	sops-nix  /run/secrets and /run/secrets-for-users, each a link to a generation folder inside the .d folder beside
//	          it, and /var/lib/sops-nix, where the module keeps its age key
//	agenix    /run/agenix, a link to a generation folder inside /run/agenix.d
//	NixOps    /run/keys, where a deployment puts the files of deployment.keys
//
// The .d folders have their own rows because the link is repointed at each activation: the generation made during a
// run is a new name inside the .d folder, which a row on the link alone would leave readable.
//
// /run/secrets is also where Docker Compose and Swarm mount a container's secrets, and where a Kubernetes
// service-account token can appear: on any system, those are refused too unless the contract says otherwise.
var builtInDenySystem = []string{
	"/run/secrets", "/run/secrets.d", "/run/secrets-for-users", "/run/secrets-for-users.d",
	"/run/agenix", "/run/agenix.d", "/run/keys", "/var/lib/sops-nix",
}

// builtInDenyRuntime is the same kind of row under the invoking user's runtime directory (/run/user/<uid>, and
// $XDG_RUNTIME_DIR when that names another; WithRuntimeDir names them), where a user-level secret manager decrypts to.
// A row is the path below the runtime directory, and exists-gated like builtInDenySystem: enumerating the runtime
// directory when the place is absent would refuse the sockets other programs make in it during the run. The rows are
// home-manager's: sops-nix's generations (defaultSecretsMountPoint, "%r/secrets.d") and agenix's links and generations
// (age.secretsDir, age.secretsMountPoint, under $XDG_RUNTIME_DIR). Adding a row is one line here and one line in
// docs/spec/builtin-deny-read.md.
var builtInDenyRuntime = []string{"secrets.d", "agenix", "agenix.d"}

// existingSystemRows is the rows of builtInDenySystem and builtInDenyRuntime that exist now, in list order and each
// path once. Existence is os.Stat's, so a link whose target is gone is not a row, as a home row is not.
func (k *compiler) existingSystemRows() []string {
	var out []string
	add := func(p string) {
		if _, err := os.Stat(p); err == nil && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, p := range builtInDenySystem {
		add(p)
	}
	for _, parent := range k.o.runtimeParents {
		base := filepath.Dir(parent)
		for _, rel := range builtInDenyRuntime {
			add(filepath.Join(base, rel))
		}
	}
	return out
}

// BuiltInSystemRow says whether path is one of the built-in rows outside the home directory: a place of builtInDenySystem,
// or a row of builtInDenyRuntime under some user's runtime directory (/run/user/<uid>). A view of a refusal uses it to say
// the row was built in; a contract that declares the same place gets the same answer.
func BuiltInSystemRow(path string) bool {
	if slices.Contains(builtInDenySystem, path) {
		return true
	}
	rest, ok := strings.CutPrefix(path, "/run/user/")
	if !ok {
		return false
	}
	uid, rel, ok := strings.Cut(rest, "/")
	if !ok || uid == "" || strings.Trim(uid, "0123456789") != "" {
		return false
	}
	return slices.Contains(builtInDenyRuntime, rel)
}
