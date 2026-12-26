<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0206: An agent may run its own servers on this computer

Status: **accepted 2026-12-25**, built at tier landlock (`internal/runtime/supervisor/ownservers_test.go`,
`internal/runtime/own_servers_integration_test.go`).

## Context

A run with a `net:` section and no `net.listen` opens no TCP port. That stops everyday work: `npm run dev`, a Go test
with an `httptest` server, Flask, Vite. `net.listen` names one port at a time, and
a port the system picks cannot be reached at all, since an entry of `net.allow` needs its number (GAPS C111). Opening
every port of this computer would also open the person's databases, Tego's dashboard and the tools of other agents.

## Decision

1. `net.own_servers: true` lets the agent run TCP servers on this computer's own (loopback) addresses, on any port, and
   connect to those servers. It is off when absent. It adds to `net.allow`, `net.ask` and `net.listen` and takes nothing
   away. It merges as `host_sockets` does (ADR 0070): only the top-level contract turns it on, and `true` in a profile is
   ignored with a warning.
2. **Listening.** Tego makes each TCP bind of the run itself, with the rights of the program that asked. A bind to all
   addresses (`0.0.0.0`, `::`) is made on this computer alone: `127.0.0.1`, or `::1` for a socket that takes IPv6 only. The
   record says what was asked for and what it became. A socket may listen when Tego bound it for the run, and Tego knows it
   by the kernel's cookie, a number no other socket ever has. Any other address of the machine stays refused, and the
   program is told that the machine does not have it (`EADDRNOTAVAIL`, not `EACCES`). Tools that look for a free port try
   it at every address of the machine. They pass over an address that is not there, but take `EACCES` for a port in use:
   webpack's dev server and portfinder would try every port up to 65535 and find none.
3. **Connecting.** For a TCP connect to this computer that no entry names, Tego asks the kernel who would take it (a
   socket diagnostics lookup of the exact address and port, the kernel's own choice of listener):
   - a socket of the run: the connect is made, rule `own_servers`;
   - nobody: the program gets `ECONNREFUSED`, as the kernel would answer, and nothing is sent. Programs that wait for
     their server to come up need exactly this answer;
   - a program outside the run: refused as before, and the record and the agent are told whose port it is;
   - no clear answer: refused as before.
4. **Afterwards.** Once the connection is there, Tego looks again: it must lead to the address Tego asked for (a program
   on the kernel's connect hook can put another one in its place, as the service translation of Cilium and Calico does),
   the other end must be a socket of this computer, and the listener must not be somebody else's. Otherwise the connection
   is cut before the program's call returns, and the record says so. A request that gets no answer within 100 ms is taken
   back, because the kernel would send it again a second later, to whoever listens there by then.
5. **A port is never shared.** Two sockets listen on one port only when both have set `SO_REUSEPORT`. No TCP socket of
   the run ever has it: Tego answers the option as set and leaves it off. The kernel's own check at `bind` and `listen`
   then keeps the run off a port that a program outside it listens on, and the other way round (`EADDRINUSE`).
6. **A port that already leads to another server is not listened on.** The kernel's check looks at one address family. So
   directly before a listen Tego asks who has the port at the other loopback address (`::1` for a server on `127.0.0.1`,
   and the other way round): a client that opens `localhost` tries both, and would take the agent's server for that
   program's. Then Tego connects a socket of its own to the port. Nobody listens there yet, so the kernel has to refuse
   it. If it does not, this machine sends the port elsewhere (a node port of Kubernetes, a container's published port, a
   `REDIRECT` rule), and the agent's connects would go there too. In both cases the listen ends with `EADDRINUSE`, at which
   many tools take the next port. A listen that an entry of `net.listen` admits is made in any case. If its port leads
   elsewhere, the key does not let the agent connect to it. Under the key Tego makes the binds and listens of a run one
   after the other, so that no thread can move the socket to another port between the look and the listen. Two cases stay:
   an outside program can start on the other address later, and where the place a port is sent to is down at the moment of
   the listen, the connect is refused and the agent gets the port.
7. **What comes first is unchanged.** Tego's own ports, live blocks, `net.allow`, `net.ask`, the gate and the ports kept
   for a model are all asked before the key. A connect of TCP Fast Open is decided as any other connect.
8. The key works at tier landlock. At the tiers that need root (cgroup and bpflsm) it does nothing yet, and
   `tego rules check` says so (`unenforced`; GAPS C112).

9. **The rules Tego makes for an agent have the key.** `tego claude`, `tego codex`, `tego pi` and `tego setup` write it with
   a comment beside it, because an agent that writes software starts a server on most days. The start screen says so in
   the row Reaches. The rules of a read-only review do not have it, nor do rules made for another command, and files made
   before stay as they are.

## Rejected

- **Opening all of this computer's addresses.** Every database, dashboard and helper on it would be open to the agent.
- **A wildcard in `net.listen` and `net.allow`.** `127.0.0.1:*` in `net.allow` is the same opening.
- **Allowing it without a key.** A contract that is closed today would open ports after an update.
- **Looking for another program's listener on the same address before each bind.** The kernel makes that check at the bind
  and again at the listen, on what is true at that moment. A look before it can only be older.
- **Asking who has the port at the bind.** A program may bind and never listen, a port the system picks is known only
  after the bind, and the answer would be older than one at the listen.
- **A filter on the socket that drops everything but this computer's traffic.** It stays on the socket and would stop a
  later connect the rules allow.
- **Giving the program a socket of Tego's in place of its own.** Options set on it, and copies of it in other processes,
  would be lost.

## What it means, and its limits

- **The agent can take any free port, as any program can.** While your database is down the agent can listen on 5432, and
  your other programs would then connect to it and may send it their password. A browser sends the cookies of `localhost`
  to every port of it. Every program and every user of this computer can connect to the agent's servers.
- A page that the agent serves runs in your browser, which has no rules of Tego's. The page can send what the agent put
  into it to any site, and it can send requests to other ports of this computer.
- A program of yours that starts later on the other loopback address (`::1` beside the agent's `127.0.0.1`) is not stopped:
  the kernel allows it, and `localhost` then leads to either of the two.
- A port the system picks is free at the address asked for. If another program has the same number at the other loopback
  address, the listen fails with `EADDRINUSE`, which few programs expect there. It is rare, and the next try gets another
  port. A kernel built without IPv6, or one without `tcp_diag`, cannot say who listens there, and every listen fails so.
- The agent can tell which ports of this computer are in use, because the answers differ. `/proc/net/tcp` says so too.
- Between the kernel's answer and the connect a few microseconds remain. In that time the run's server would have to end
  and another program take its port. Tego looks again after the connect and cuts such a connection, so only another
  thread of the agent that is already writing at that moment could get bytes through.
- An address translation that is added while the agent's server runs, and sends its port elsewhere, is seen only once a
  connection is there. Tego cuts it after some 20 ms. Until then another thread of the agent can send a request through it
  and read the answer.
- On a TCP socket of such a run `SO_BINDTODEVICE` fails with `EPERM` and `TCP_FASTOPEN_CONNECT` with `EOPNOTSUPP`. Both
  would let a connect go elsewhere, or later, than Tego decided. Every other socket keeps its options.
- Two servers of the run that share one port on purpose do not work: the second one gets `EADDRINUSE`.
- A program that first binds its own end of a connection to all addresses (`0.0.0.0:0`) gets a socket on `127.0.0.1`. Its
  connect to another machine then fails with `EINVAL`, also where `net.allow` names that machine. Without the key the bind
  itself is refused.
- A server's queue of waiting connections is at least 4096 long (or the system's limit), whatever it asked for, so that
  many connects at once do not wait in the kernel.
- UDP is unchanged: a run may bind any UDP port, and a UDP connect needs its entry.
- It needs Linux 5.14 and the kernel's TCP socket diagnostics (`tcp_diag`). Without the first, listening and connecting stay
  refused as before the key; without the second, a listen fails and a connect is refused.
- Tego remembers the last 65,536 sockets it bound for a run. A server older than that is no longer reached.
