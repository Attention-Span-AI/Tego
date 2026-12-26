// SPDX-License-Identifier: AGPL-3.0-only

// Package mcprelay is Tego's MCP relay (ADR 0126 §4): the launcher-side service that stands between a run's agent
// and each MCP server the contract puts behind it (an mcp[] entry with a tools: key). It decides every tools/call
// (allow, ask a person on the run's broker, or deny with a clean JSON-RPC error), hides denied tools from tools/list,
// records every decision as an mcp line (source proxy), and reads the run's live switches (internal/mcptools) so a
// person can change a tool's rule while the run goes on, both ways.
//
// A stdio server is reached through Tego's own shim (`tego mcp relay`), which the agent's MCP client runs in place
// of the declared command: the shim connects to this service's control listener, is admitted only when its peer is
// the launcher's own tego image inside the run's cgroup with the declared argv, starts the server over sockets only it
// holds, and forwards nothing the service did not say to. What the service says to forward is a client line in one wire
// form (wireLine), never the agent's bytes, so a server that ends lines where the relay does not still reads the
// message that was decided. The supervisor's gate (Relayed) refuses a start of the
// declared server unless it is the shim's registered child, pinned by a live pidfd before the shim releases it to exec.
// The program a stdio server runs is the file its command led to when the run started: New pins it (PinProgram) and
// the server's stage runs that file and no other (execProgram), whatever a name on its way leads to later. The service
// reads a shim's lines only once that gate took its child's exec: a child that started another program than the
// declared one, or a connection with no start, is ended with nothing decided (the 2026-12-22 amendment, item 8).
// A shim-only command grant needs no extra stage pattern: the shim prepares its fresh release socket and exact
// vector, and only its child holding that socket at fd 3 can receive a process-bound runtime stage allowance.
// The shim must still be the admitted process and hold no TCP socket but the admitted one. No process of the run can
// ptrace the shim or the server or pidfd_getfd their sockets: the run's filter refuses those calls when a stdio server is
// relayed (enforce/landlock's relay arm, ADR 0126 amendment 2026-12-21). The server starts with the run's start
// environment, which the launcher gives the service (UseServerStart) and the shim hands its stage (Release), never with
// the environment the agent gave the shim (the same amendment, item 4), and in the run's start folder, never in the
// shim's (item 6). The decisions are made
// here, outside the run, from the contract and an overlay the agent cannot write; the decision itself is
// pkg/policy/mcptool's.
//
// A JSON-RPC batch is decided member by member (planBatch, MaxBatch), and a Locked run (Options.Adjustable false, the
// zero value) applies only the live switches that are no looser than the contract (mcptool.WithinContract): ADR 0126.
//
// Business-bearing servers are refused before listener/client configuration or
// legacy protocol admission. This service cannot establish the trusted worker
// and durable admission owner that such a server needs. Defense at clientLine,
// decideCall, serverLine and HTTP entry prevents a synthetic/miswired service
// from falling through to ordinary forwarding.
//
// The service is a source.LoopbackSource the run lists in Deps.Extra: neither a capture nor an observe source. Its
// listener's port is admitted to the run through Endpoints, and Vars gives the agent TEGO_MCP_RELAY and
// TEGO_MCP_CONFIG (a Claude Code mcpServers file naming the shim for each relayed server).
//
// Imports: the standard library, internal/platform/peer, internal/platform/proc, internal/platform/sys, internal/runtime/source,
// internal/runtime/ask, internal/runtime/derive/mcp, internal/mcptools, pkg/policy/mcptool, pkg/spec/identity,
// pkg/spec/record, golang.org/x/sys/unix.
// Must not import: internal/check, internal/control, internal/runtime (the run imports this), internal/cli.
package mcprelay
