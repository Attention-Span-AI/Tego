<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0184: Tego is AGPL-3.0-only

Status: **accepted 2026-12-17**; built; first released in v0.2.0. It supersedes the root licence of ADR 0012.
What ADR 0012 decides for `bpf/` stands.

## Decision
1. The root `LICENSE` is the GNU Affero General Public License, version 3 (the text of
   https://www.gnu.org/licenses/agpl-3.0.txt, byte for byte). Every file of ours carries
   `SPDX-License-Identifier: AGPL-3.0-only`. "Only", not "or later": a later version of the licence applies when we
   choose it, not by itself.
2. `bpf/` is unchanged: the kernel programs and the headers written for them stay `GPL-2.0-only OR BSD-2-Clause`
   with `SEC("license") = "Dual BSD/GPL"`. The kernel refuses an LSM program and the GPL-only helpers under a licence
   string it does not take as GPL-compatible, and AGPL-3.0 is not one. The BSD option is what lets a binary under
   another licence carry the objects as data (ADR 0012). `vmlinux.h`, the vendored libbpf headers, the icons, the font
   and every third-party notice keep their own terms.
3. What was already published stays as published: the releases up to and including v0.2.0-rc.7 are Apache-2.0, and a
   copy of one keeps that licence. (Amended 2026-12-25: with v0.2.0 those releases are outdated and their files are no
   longer offered. That changes nothing in the licence of a copy somebody has.) The Apache-2.0 text moves to `LICENSES/Apache-2.0.txt`, travels in the licence archive
   and in the binaries (`tego licenses`), and NOTICE says why it is there.
4. A file whose bytes a release pinned keeps the header it was published with: the preset revisions released
   before this decision (`pkg/spec/presets/v1/ci.yaml`, `no-prod.yaml`, `no-secrets.yaml`, `repo-only-writes.yaml`)
   are frozen by `TestReleasedRevisionsAreFrozen` and stay Apache-2.0, as published. A preset revision released
   from now on carries the new header.
5. `scripts/check-spdx.sh` refuses the old `Apache-2.0` header on a source file of ours, so a new file cannot bring
   it back. The check knows no exception today (the frozen presets are YAML, which it does not read); one is a
   line in the script and a sentence here.
6. The OCI label, the Nix package's `meta.license`, the Rust workspace's `license` and the public README's badge say
   AGPL-3.0-only.

## What it does not decide
Whether some parts are offered under a more permissive licence: the published formats under `spec/`, the Rust
verifier, the example contracts under `examples/` and the GitHub Action are the parts other people implement
against, embed or copy. Today they are AGPL-3.0-only like the rest; an exception is a line in the check, a header
sweep and a sentence here.

## Consequences
- A person who runs Tego unchanged has no new duty. A person who changes Tego and lets others use it over a network
  must offer them the changed source (section 13 of the licence).
