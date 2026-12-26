// SPDX-License-Identifier: AGPL-3.0-only

// Package setup composes the agent.yaml `tego init --preset` writes (ADR 0068): the presets a
// contract extends (pkg/spec/presets), the folders --write and the project's markers name, and the hosts
// --allow-host names, each host group expanded into concrete host:port entries. The contract stays the single
// readable truth: init never writes a group or a marker as contract syntax, only the entries they stand for, each
// with a comment saying why it is there.
//
// # The API
//
// This is the stable entry a caller other than `tego init` uses too, such as a dashboard page that sets up a new
// agent from a form. Each call is safe to repeat; only ApplyAt, CreateAt and RemoveAt write.
//
//   - Options is the form: Presets, Writes, Hosts, Command, Name, Dir (absolute, its symlinks resolved), Home.
//   - Draft(Options, CheckEnv) (*Result, error) composes and compiles offline, creating nothing: Result.Contract is
//     the agent.yaml bytes, Result.Diagnostics what compile found (labelled Dir/agent.yaml) and Result.OK says none
//     is an error. A mistake in the options is a *UsageError (IsUsage) whose text names the fix and the known
//     values; a contract that does not compile is a Result with OK false, never an error.
//   - ApplyAt(ctx, root, *Result, dir, CheckEnv) makes Result.MakeDirs, the folders the contract names that do not
//     exist yet, beneath root, the project folder dir as the caller opened it (beneath.Root) and keeps for its own
//     writes, as tego init does; it compiles again with them in place, since compile skips the rest of an entry's
//     checks while its folder is missing; when that compile refuses, ApplyAt removes what it made and returns ok false.
//     Write Result.Contract to Dir/agent.yaml (ContractFile) beneath the same root after an ok ApplyAt, and add
//     Result.Ignore to the .gitignore. CreateAt(ctx, root, *Result, dir) makes the folders alone, beneath the project
//     folder the caller opened once (beneath.Root: no symlink on its path) and holds, with internal/platform/beneath, a
//     component at a time (openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS, or openat O_NOFOLLOW where openat2 is refused,
//     as inside a tego run): a symbolic link on the way is refused with an error naming it, so a link swapped in after
//     the caller checked dir never leads a folder out of the project. RemoveAt(root, made) takes away what CreateAt
//     made, as a caller whose own check or write failed after it does: only while empty, with unlinkat AT_REMOVEDIR
//     beneath the same descriptor, so it never unlinks a file, removes through a link, or looks for the project by its
//     path again; ApplyAt's own cleanup is RemoveAt's. The callers are tego init, tego setup's rules (the guide) and
//     the dashboard's Save, which also checks the descriptor against what it reviewed.
//   - Compose(Options) is Draft without the compile; Check(bytes, dir, CheckEnv) compiles any contract bytes as the
//     agent.yaml in dir, offline.
//   - KnownPresets and ParsePresets name and read the presets; presets.HostGroups names the @groups.
//
// CreateAt and ApplyAt check cancellation before each mkdir, and ApplyAt after compile. A path read that resumes
// after cancellation cannot start another mkdir; a mkdir already submitted can still finish. ApplyAt uses the same
// best-effort empty-folder cleanup on cancellation as on compile refusal.
//
// CheckEnv carries the machine the compile runs against (the machine config, the profile source, compile options
// such as agent.WithPATH): the caller supplies it, so this package reads no machine config. `tego init` passes what
// `tego compile` uses, so a contract init writes compiles as compile compiles it.
//
// Imports: the standard library, golang.org/x/sys/unix, internal/platform/sys (the owned descriptors) and
// internal/platform/beneath (the walk CreateContext makes the folders through), internal/agentknow, pkg/spec/agent,
// pkg/spec/config, pkg/spec/presets.
// Must not import: the engine (internal/runtime, internal/policy/decide, internal/bpf, internal/ledger,
// internal/check, internal/cli; depguard setup-never-imports-engine).
package setup
