<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0201: The events table says a refusal under no rule in words

Status: **accepted 2026-12-24**, built.

## Context

The record names the rule of an action that no entry of the contract names `unmatched`. It is no rule's name. The
receipt, the dashboard and the sentence an agent reads already say it in words. The table of `tego events` printed
the record's word.

## Decision

| | Before | Now |
|---|---|---|
| the Rule column and the `--cells` rule cell of a refused line under no rule | `unmatched` | `no rule allows it` |
| an observed or allowed line under no rule | `unmatched` | unchanged |
| the record, `--json`, `--rule unmatched` | `unmatched` | unchanged |

A script that matched `unmatched` in the table or the cells of a refused line must match the new words, or read
`--json`.
