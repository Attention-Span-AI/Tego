// SPDX-License-Identifier: AGPL-3.0-only

package pi

import "strings"

// The Pi command-line words the provisioner reads (Pi 1.11.0, docs/cli.md and src/main.ts).
const (
	// flagExtension is "-e <path>" (also --extension): load one extension file for this invocation. It is repeatable,
	// and a file named so still loads under --no-extensions.
	flagExtension = "-e"
	// flagAgentDir is "--agent-dir <dir>", which Pi takes out of its arguments before it looks for a subcommand.
	flagAgentDir = "--agent-dir"
	// flagProvider and flagModel choose the session's model: "--provider <id>", "--model <pattern>", where the pattern
	// may be "<provider>/<model id>".
	flagProvider = "--provider"
	flagModel    = "--model"
	// endOfOptions ends Pi's options: what follows is the prompt.
	endOfOptions = "--"
)

// chosenProvider is the provider id args (a pi argv without its argv[0]) name for the session's model, "" when they name
// none: Pi then takes the model its settings say, which the extension looks at when the session starts.
func chosenProvider(args []string) string {
	named, fromModel := "", ""
	for i := 0; i < len(args) && args[i] != endOfOptions; i++ {
		if i+1 == len(args) {
			break
		}
		switch args[i] {
		case flagProvider:
			i++
			named = args[i]
		case flagModel:
			i++
			if id, _, ok := strings.Cut(args[i], "/"); ok {
				fromModel = id
			}
		}
	}
	if named != "" {
		return named
	}
	return fromModel
}

// subcommands are the first arguments under which Pi starts no session and loads no extension from -e: its package,
// sign-in and MCP commands. Pi recognizes one only as its first argument, --agent-dir and its value apart.
var subcommands = map[string]bool{
	"install": true, "remove": true, "uninstall": true, "update": true, "list": true, "config": true,
	"auth": true, "mcp": true,
}

// subcommand is the subcommand args (a pi argv without its argv[0]) starts, "" for a session.
func subcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == endOfOptions:
			return ""
		case a == flagAgentDir:
			i++
		case subcommands[a]:
			return a
		default:
			return ""
		}
	}
	return ""
}

// withExtension is argv with "-e path" inserted at index 1, right after argv[0], so that neither a "--" nor a
// positional prompt can take it for a message.
func withExtension(argv []string, path string) []string {
	out := make([]string, 0, len(argv)+2)
	out = append(out, argv[0], flagExtension, path)
	return append(out, argv[1:]...)
}
