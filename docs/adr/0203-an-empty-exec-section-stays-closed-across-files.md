<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0203: An empty `exec:` section stays closed when another file adds a refusal

Status: **accepted 2026-12-24**, built (`TestExecEmptySectionAcrossExtends`, `TestExecOtherKeysBesideADenyList`,
`TestExecEmptySectionRefusesAtEveryTier`). Amends [ADR 0048](0048-exec-command-rules.md) (1) (the mode across
`extends`) and SEMANTICS §1. The merge table of ADR 0065 keeps its rows and classes.

## Context

The mode of an `exec:` section is the keys that are present (ADR 0048 (1)). `exec: {}` restricts images: no program
runs but the agent's command. A `deny` or `ask` key without `allow` is a deny-list: images are unrestricted and the
command rules apply. Over `extends` the keys of all files are read together, so `exec: {}` in one file and
`exec: {deny: [git push]}` in another make a deny-list. A file that only refuses then ends a restriction that another
file wrote.

ADR 0048 met the same shape once and closed it: an `allow:` key with no value beside a deny-list of another file is an
error, because "an allow key, even `allow: []`, restricts images". `exec: {}` was left.

## Decision

1. A file of the chain that writes an `exec:` section **with no key at all** restricts images for the merged section,
   as `allow: []` does. A `deny` or `ask` key of another file adds its command rules and does not lift that. It holds in
   both directions, contract over profile and profile under contract, and between two parents.
2. The merged section then has a present, empty `allow`. `Canonical` already writes `allow: []` for a restricted section
   that has command rules, so the run's own copy says what was enforced.
3. `tego compile`'s line about the mode names the file that wrote `exec: {}` as its source.
4. A section that holds only other keys (`anonymous`, `assurance`, `privileged`) says nothing about images. Beside a
   deny-list of another file it stays a deny-list, as today, and compile says so in one warning at that section's
   line: "this section alone would refuse every program; with the deny list of <file> every program may run; write
   `allow: []` to keep programs closed". Changing it silently would stop agents whose author asked for
   `assurance: kernel` over a shared deny-list.
5. One file with both keys is as before: `exec: {deny: [...]}` alone is a deny-list.

## Consequences

- Contracts that combine `exec: {}` with a deny or ask list of a profile become stricter: programs that ran are
  refused. Their contract hash changes, so their kept "always" answers are asked again once. The changelog names both.
- A contract of one file, and a chain where some file has an `allow` key, compile to the same bytes and hash as before.
- A recorded contract is one file and loads as before.
