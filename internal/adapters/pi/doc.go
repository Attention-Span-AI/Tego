// SPDX-License-Identifier: AGPL-3.0-only

// Package pi is the Pi adapter (Layer 3, ADR 0181): the provisioner for a run of Pi, the terminal agent
// whose command is pi.
//
// Pi has no permission prompts and no hooks file. Its extension point is a JavaScript module loaded into the Pi
// process, and `pi -e <file>` loads one for a single invocation without touching Pi's own folders. Provisioner
// returns such a file for the run's runtime directory, <runtime dir>/tego-pi.js, and for a resolved pi command an
// argv with -e and that path at index 1. The file (extension.js) does three things and nothing else:
//
//   - after each tool result, when Pi would stop and once before the first prompt it starts `tego hook pi` (the command
//     the Claude Code adapter's hook is, internal/adapters/claudecode: same payload, same answer, same cursor and
//     claims) and adds the text it prints to what the model reads, so the model learns why an action was refused;
//   - it sends each request for the address of a models[] entry to the forwarder's listener for that entry, whichever
//     provider of Pi's makes it, because Pi reads no base-URL variable (routesFor). The addresses and URLs are written
//     into the file: it reads no environment. It changes the way a call takes, never what the run may reach;
//   - it registers the servers behind Tego's MCP relay in Pi, from the client config in the runtime directory.
//
// The file is made by the launcher, 0444, and is gone with the run; nothing of Pi's own (~/.pi/agent,
// PI_CODING_AGENT_DIR, a project's .pi/) is written. A pi command that starts no session (pi install, pi auth and the
// other subcommands) is provisioned nothing, and a command that is not pi itself keeps its argv and gets
// TEGO_PI_EXTENSION for a wrapper to pass on.
//
// Imports: the standard library, internal/adapters/claudecode (the hook's words) and pkg/spec/harness only.
// Must not import: the engine, internal/ledger, internal/check, internal/cli, internal/bpf, github.com/cilium/ebpf
// (depguard adapters-never-import-engine).
package pi
