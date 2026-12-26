# ADR 0129: Demo command output and ownership of generated directories

Status: **accepted 2026-11-03**; implemented in the demo scripts and developer cleanup tools.

## Decision

The supply-chain demo has one command printer for launch, backup and all other
printed commands. It masks `CLAUDE_CODE_OAUTH_TOKEN` and `ANTHROPIC_API_KEY`
assignments before quoting. Execution receives the original argument vector.
Quiet output uses the same printer. Login values are inserted as one argument,
including values with whitespace or newlines.

Setup claims generated state with a regular, nonsymlink ownership marker. The
demo markers contain the physical directory path. Reset validates ownership and
protected paths before stopping processes, deleting children or rotating ledgers.
The main demo removes an explicit list of generated children and retains its
stage, marker and unrelated siblings. Supply-chain setup can share the source
kit's directory, but may claim its reserved child names only when they are absent.
Neither project-shaped directories nor arbitrary `stamp` files establish ownership.
Ledger rotation reserves a unique empty destination with `mktemp` and moves
with `mv -T`; a timestamp collision must never claim an unrelated directory.
Newlines in generated-state paths or old-ledger candidates are refused before
the line-oriented prune list can split a path into another marked directory.

Developer tools which reuse configurable output directories share
`scripts/safe-output-dir.sh`: new or empty directories can be claimed; nonempty
directories require the tool's regular ownership marker. Physical home paths,
checkout roots and their ancestors are refused even with a marker. The BPF
scratch tree now needs its own marker too.

## Why

Review H4 reproduced a login in backup's command output with a synthetic
canary. H5's scratch reproduction deleted an unrelated stage directory. The
wider audit also reproduced deletion through an unmarked live-demo ledger,
lookalike supply-chain sides, colliding or newline-split rotation paths,
unmarked BPF scratch, an unrelated toolchain stamp,
symlink markers in coverage and benchmark output, and the stand-in agent's
unmarked `PROJECT/src`. Each has a retained shell regression.

## Consequences

Old unmarked generated state must be moved aside manually, or a fresh path
chosen; scripts do not silently adopt it. A newly rotated supply-chain ledger
contains its ownership marker even when it holds no runs. The stand-in agent's
delete scene requires the fake project marker written by `plant()`.

These shell checks prevent accidental selection and ordinary symlink misuse.
Markers are not authentication against another same-user process, and shell
path validation does not pin directory descriptors against concurrent renames
or symlink replacement. Keep generated state private and stop a demo before
resetting it. The scripts are operator tooling, outside the engine's adversarial
filesystem enforcement boundary.

`scripts/demo-credentials_test.sh`, `scripts/demo-reset_test.sh` and
`scripts/cleanup-guards_test.sh` run in CI's `scripts-and-workflows` job and in
precommit. Their destructive cases use scratch trees and stand-ins, including
a stand-in `rm` for the real-root refusal probe.
The three demo kit directories are global fixtures in `tools/affected`, so an
in-between gate cannot skip the shell self-tests when their copied inputs change.

## Amendment: round 2 review (2026-11-03)

Directory emptiness must not be inferred from captured filenames: shell command
substitution removes trailing newlines, so `$(ls -A ...)` can hide an entry named
only with newlines. The shared output guard, demo claim functions and timing
budget output guard now use `find` to emit a fixed nonnewline character per
immediate entry, including hidden entries, and refuse on enumeration failure.
Ledger rotation uses the same enumeration excluding only its ownership marker.
Scratch regressions preserve valuable files under newline-only child directories
and verify refusal before a marker is written. Coverage and toolchain tests first
reproduced deletion of those files; all demo claim sites are also exercised.

Both demo `shq` functions write the opening quote, escaped bytes and closing quote
directly, without an inner command substitution that trims the value. Login
regressions cover one or multiple trailing newlines and newline-only values for
both supported variables, comparing received files with `cmp`. The main demo's
matching `q` helper also preserves bytes, with a retained regression that first
reproduced its argument truncation. Redacted command
output still uses the same single printer. These fixes preserve the operator
tooling boundary above; no authenticated agent or root-tier behavior is claimed.

## Amendment: BPF scratch migration (2026-11-04)

Integrating NET09's BPF changes with the cleanup guard makes precommit reproduce
objects in the legacy fixed-path scratch directory. An old successful check
leaves only an empty `lock` there, which the new guard initially refused as
unmarked state. Changing the scratch path would change the BTF bytes.

Only the BPF caller opts into migration of this lock-only directory. After the
usual physical-path and protected-directory checks, the guard requires an owned,
nonsymlink, single-link, empty regular lock file. It acquires its exclusive lock,
rechecks it and enumerates all other entries before creating the ownership marker.
No generated tree or other data may be present; hidden and newline-only entries,
aliases, nonempty locks and enumeration failures still refuse without claiming
the directory. Other callers retain the original new/empty-or-marked rule.
`scripts/check-bpf-objects_test.sh` reproduces the migration failure and covers
those refusals. The same-user path-replacement limit above remains.

The toolchain cache contains real files, so it has no such migration. Its default
is now `tego/bpf-toolcache` under the cache root; the old unmarked
`tego/bpf-toolchain` is left untouched. A fresh default fetches the pinned,
checksum-verified toolchain and writes its marker. Explicit unmarked nonempty
paths still refuse, even with a matching stamp.

The new cache basename has the same length as the old one. With identical pinned
compiler and libc hashes, `bpf-toolchain-owned` changed four generated objects and
their adoption metadata; both the legacy path and `bpf-toolcache` reproduced all
49 generated files exactly. Custom cache paths can therefore change the output;
the fixed-path reproduction check remains the authority. No generated object was
changed for this migration.

## Amendment: the toolchain runs at a fixed path too (2026-12-18)

"Custom cache paths can therefore change the output" held for more than custom paths: the reproduction check
fixed the tree's path and ran the toolchain from wherever it was kept, so the committed objects reproduced only
on machines whose cache path was about as long as the one they were made at. On 2026-12-18 the same toolchain kept
at a 77-character path, not the default cache's 40 characters, made `planetestfill_bpfel.o` with two BTF forward
declarations in the other order, and the check refused the committed object. The 2026-11-21 version of that
object fails the same experiment.

Cause (`bpf/README.md` has the detail): LLVM 20.1.8's BPF backend writes forward declarations in the order of the
memory addresses of its debug-info nodes, and those follow the length of every path string clang allocates,
among them the `-resource-dir` the toolchain's wrapper passes and the real path of clang's executable, which clang
reads from the kernel.

Decision: `scripts/check-bpf-objects.sh` copies the toolchain from where it is kept to `pinned-bpf-toolchain`
inside its verified scratch directory and gives `make gen` that directory. Every path of the toolchain that
reaches clang is then the same string on every machine.

Considered and not taken:

- A link at the fixed path. The kernel still names the real location to clang, and in a scan of lengths that
  location alone changed the object. `safe_output_dir` also refuses a link as the toolchain directory.
- A link, and `-no-canonical-prefixes` in the wrapper, which takes the real location out of clang's input. It
  changes the wrappers and so the stamp: every tree whose script expects the other stamp would empty a shared
  cache and fetch it again, in turns. It also rests on clang having no other way to learn where it is.

The copy passes the toolchain script's guards as they are: it is a real directory of the caller's that holds the
script's marker and stamp. It costs about 350 MB in the scratch directory for the length of a run. The fixed path
is as long as the default cache's path, where the committed objects were made, so no generated object changed.

Not covered: the environment variables clang reads itself. `SOURCE_DATE_EPOCH` and `C_INCLUDE_PATH` each changed
the object in a direct compile. The wrapper is the place to remove them, at its next version change. (Amended
2026-12-19: `make gen` removes them, and the other include-path and driver-override variables clang reads, before it
runs `go generate`, so the check and a developer's own `make gen` both run without them and the wrapper's version,
which a CI cache keys on, stays as it is. `SOURCE_DATE_EPOCH` is set in every `nix develop` shell.)

Not covered either: the kernel's address-space randomization, the same defect from another side. At the fixed
paths no run has differed (fourteen runs of the check, and one with randomization off that made the same bytes),
but at another path length one source compiled to two different objects from run to run, and to one with
randomization off (`bpf/README.md`). LLVM's main branch and its 21 and 22 release branches still order that table
by address, so a newer compiler does not end it. What would: writing the forward declarations in an order that
does not come from addresses, by a step after clang, or running the generation with randomization off once that
is shown to give the same bytes on a hosted runner.
