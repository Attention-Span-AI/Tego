<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0200: What `prog:` and `-path:` find in Logs

Status: **accepted 2026-12-24**, built.

## Context

The Logs query names a line's program with `prog:`. A refused start changes no process's program, so the refused
line is counted under its caller: `prog:curl` did not show a refused curl. `path:` could not be left out with `-`,
as most other keys can.

## Decision

| | Before | Now |
|---|---|---|
| `prog:<name>` | the lines a process wrote while running `<name>` | those, and the refused starts of `<name>` |
| `-prog:<name>` | left out the lines of a running `<name>` | leaves out the refused starts of `<name>` too |
| `-path:<file or folder>` | an error: `path` cannot be left out | leaves out the lines that name it or what is in it; each `-path:` given counts |

The Process column keeps naming the program that was running. The Program facet lists the programs that ran, and
the count of each holds its refused starts, so it stays what the value matches.

A saved search needs no change. One that used `-prog:<name>` to keep a program's refusals in view must now search
for them by another term, such as `verdict:refused`.
