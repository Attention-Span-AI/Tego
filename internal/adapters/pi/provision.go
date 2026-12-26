// SPDX-License-Identifier: AGPL-3.0-only

package pi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/adapters/claudecode"
	"github.com/attention-span-ai/tego/pkg/spec/harness"
)

// ExtensionFile is the extension the provisioner has the launcher make in the run's runtime directory. The agent
// cannot change it: a contract whose write entries reach that directory is refused. Its mode, 0444, is not what
// holds it, since the agent owns the file.
const ExtensionFile = "tego-pi.js"

// envPiExtension names the extension file in the agent's environment, for a wrapper to pass on (pkg/spec/identity
// EnvPiExtension; the adapter may not import identity, and TestNamesMatchTheEngines keeps the two equal).
const envPiExtension = "TEGO_PI_EXTENSION"

// piName is the basename of the Pi CLI: a command with another name is a wrapper, whose argv is left as it is.
const piName = "pi"

// mcpConfigFile is the MCP relay's client config in the run's runtime directory (internal/runtime/mcprelay ConfigName,
// which an adapter may not import).
const mcpConfigFile = "tego-mcp.json"

// errProvision is a run the provisioner cannot provision.
var errProvision = errors.New("pi provision")

// Provisioner is the Pi harness's provisioner (ADR 0181): it installs the reason hook, the forwarder's routes and the
// relay's tool servers in the run through one extension file and nothing else. Pi's own folders are never written: an
// extension there would outlive the run and be loaded by every later session, governed or not.
type Provisioner struct{}

// Provision is the run's provision. The hook argv is the tego executable, then hook pi --reason <the reason file>
// --mode json; the file holds that argv, the run's model listeners (routesFor) and, when the run has servers behind
// Tego's MCP relay, the path of the relay's client config. For a resolved pi command that starts a session the argv
// becomes pi -e <runtime dir>/tego-pi.js and then the user's arguments. A pi subcommand (install, auth, mcp and the rest)
// starts no session, so it is provisioned nothing. Any other command (harness: pi set on a wrapper) keeps its argv. The
// agent's environment gains TEGO_PI_EXTENSION, the file's path, whenever the file is made. Nothing is written here: the
// launcher makes the file.
func (Provisioner) Provision(run harness.Run) (harness.Provision, error) {
	switch {
	case len(run.Argv) == 0:
		return harness.Provision{}, fmt.Errorf("%w: the run has no command", errProvision)
	case run.ReasonFile == "" || run.RuntimeDir == "":
		return harness.Provision{}, fmt.Errorf("%w: the run has no reason file for the hook to read", errProvision)
	case !filepath.IsAbs(run.TegoExe):
		return harness.Provision{}, fmt.Errorf("%w: the tego executable %q is not an absolute path", errProvision, run.TegoExe)
	}
	direct := filepath.Base(run.Argv[0]) == piName
	var args []string
	if direct {
		args = run.Argv[1:]
		if sub := subcommand(args); sub != "" {
			return harness.Provision{Summary: "nothing: pi " + sub + " starts no session, so no extension is loaded"}, nil
		}
	}
	hook := []string{run.TegoExe, claudecode.Verb, claudecode.HarnessPi, "--reason", run.ReasonFile, "--mode", claudecode.ModeJSON}
	routes := routesFor(run.Models, args)
	toolServers := filepath.Join(run.RuntimeDir, mcpConfigFile)
	if !regularFile(toolServers) {
		toolServers = ""
	}
	b, err := extension(hook, routes, toolServers)
	if err != nil {
		return harness.Provision{}, fmt.Errorf("%w: %w", errProvision, err)
	}
	path := filepath.Join(run.RuntimeDir, ExtensionFile)
	p := harness.Provision{
		Env:      []string{envPiExtension + "=" + path},
		Files:    []harness.File{{Dir: harness.Runtime, Name: ExtensionFile, Bytes: b}},
		Hook:     &harness.Hook{Argv: hook},
		Routes:   routes.ids,
		Unrouted: routes.unrouted,
	}
	what := ExtensionFile + " with the hook after each tool result, at the end of a turn, when Pi would stop (not in print mode) and before the first prompt (--mode " +
		claudecode.ModeJSON + ")"
	what += routes.words()
	if toolServers != "" {
		what += "; the tool servers of " + toolServers + " (Tego's MCP relay) are registered in Pi"
	}
	if direct {
		p.Argv = withExtension(run.Argv, path)
		p.Summary = what + "; pi is given -e " + path
	} else {
		p.Summary = what + "; the command is not pi, so its argv is kept: a wrapper passes -e \"$" + envPiExtension + "\""
	}
	return p, nil
}

// words is the summary's clause for the routes, "" for a run with no forwarder.
func (r modelRoutes) words() string {
	var out string
	if len(r.ids) > 0 {
		out = "; Pi's " + strings.Join(r.ids, " and ") + " model calls go through the run's forwarder"
	}
	if len(r.custom) > 0 {
		out += "; so does each call of a provider of yours (models.json) to " + strings.Join(r.custom, " or ")
	}
	return out
}

// regularFile reports whether p is a regular file, no link followed.
func regularFile(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}
