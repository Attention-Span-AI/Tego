// SPDX-License-Identifier: AGPL-3.0-only

// Package scan finds the agents and agent-like programs on a machine: processes, installed programs, settings and
// project files, MCP servers, systemd units and cron entries. It is the collection side of `tego scan`; the CLI owns
// record cross-checks and every write. Every read is bounded and goes through a pinned descriptor whose type, owner
// and identity are checked before the data is opened and after it is read. A snapshot keeps fact codes and typed
// paths, never argv, environment or file values. Discovery group evidence needs root-owned account files without
// group or other write bits, read in two fresh passes whose bytes and descriptor identity agree; a root edit that
// leaves both passes equal is outside that guarantee (see grouptrust).
//
// Imports: standard library, x/sys/unix, platform/sys, grouptrust, runscope, watch/sig, scan/catalog, scan/result, spec/identity.
// Must not import: runtime, policy, BPF, doctor, ledger, guide, control or CLI.
package scan
