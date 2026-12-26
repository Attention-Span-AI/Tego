# ADR 0179: a contract with no net: section refuses connections; net: {mode: open} allows every destination

Status: **accepted 2026-12-21** (a decision of that day, which removed the limit "Tego limits only what the
rules name" for the network); built. Amends SEMANTICS §1's `no net:` row and its 2026-09-24 and 2026-10-25 amendments,
§5's paragraphs that read "with no `net:` section", ADR 0070 (the unix-only state is now `net: {mode: open}`'s), and
agent-contract R19.

## Context

A contract with no `net:` section denied no IP destination (SEMANTICS §1): every host on the internet was reachable,
and only the unix side was narrowed (ADR 0070). A person who wrote rules for files and programs and none for the
network got a run that could send anything anywhere, and nothing in the run's start said so. The decision is that the
network starts closed and the contract opens what it names. (*Amended 2026-12-22:* a sentence here said what three
other products do by default; it had no source and is withdrawn.)

The schema has no wildcard destination: a `net.allow` entry is a host, address or CIDR with a port, or a unix socket
(`ParseEndpoint`), and port 0 means ICMP only. So the old behaviour needs a named form, as `live.mode`,
`net.dns.mode` and `fs.reads` are named.

## Decision

1. **The default.** A contract none of whose files (the contract and the profiles it extends) writes `net:` gets the
   section `net: {}`, with one `net.allow` entry `host:port` for each `models:` endpoint unless the contract pins
   `capture: forwarder`. Load makes it after the extends merge (`agent.loader.netDefault`), so every component after Load
   sees a `net:` section and decides as it does for one written by hand: at every tier connects, addressed datagrams,
   listens, socket families and unix destinations follow §5 under a section. What the run still reaches is what any
   `net:` section gives it: name lookups as `net.dns.mode` says (`system`, the default, keeps the machine's resolvers;
   `broker` the broker's socket), Tego's own endpoints (the capture forwarder's listener, the DNS broker, the relays),
   the unix sockets a process of the run binds under a write entry, and the entries above.
2. **The model hosts.** Under the forwarder (pinned, or `capture: auto` where the machine gives it) the forwarder, which
   is Tego's and outside the run's rules, reaches the model host, and a direct connect stays refused by the `models[]`
   guard whatever `net.allow` says. Under uprobe or off capture the agent connects itself, so the default lists the
   endpoints; under `auto` it lists them too, since the machine decides which capture the run gets. A contract with
   `models[].routes` or a budget (`limits.tokens`, `limits.cost_usd`) therefore still reaches its model hosts, by a
   named entry and not by an open network. The entries never raise `model-direct-bypass` (E27): the author wrote no line
   to remove.
3. **The open form.** `net: {mode: open}` allows every destination: Load turns it into the state a contract with no
   `net:` section had before (a nil `Contract.Net`, `RuleTable.NetUnrestricted`), with ADR 0070's unix-only state and
   `host_sockets: true` as they were. `mode` takes the one value `open`, and no other `net:` key beside it (a
   contradiction). It is the top-level contract's own (`classRefusedInProfile`), and it cannot open what a profile's
   `net:` section restricts (a contradiction naming the profile): `net: {mode: open}` over `tego/no-prod` would loosen
   the preset. `Canonical` writes a nil section as `net: {mode: open}`, so a run's `contract.yaml` loads back to the same
   table (R13); the default section is written as itself, `net: {}` with its entries.
4. **One line.** `tego compile` and the run's start print one warning, `net-default`: why a connection is refused and
   how to open it, `no net: section, so every connection is refused but name lookups and Tego's own endpoints: name each
   host the agent needs under net.allow, or write net: {mode: open} to allow every destination` (with "and the models:
   hosts" when the contract has models). It is a warning, not a note, so a quiet run's start prints it. A record-only
   run (`tego run --observe`) refuses nothing, so its compile is not given the line (*amended 2026-12-22*). `compile`'s
   net line reads `every destination refused but Tego's own and the entries below (no net: section)`, and `--json`
   adds `net_default: true`.
5. **host_sockets.** `host_sockets: true` without `net:` now has no effect (the default is a section, which decides
   unix destinations by its entries); compile warns, `net-default`, naming `net: {mode: open}`.
6. **Not changed.** A contract with a `net:` section compiles to the same table and the same `contract_hash` as before.
   An ask is a `net.ask` entry, so a contract with network asks has a section already; the default adds no ask scope,
   since no ask entry spells "any destination" (an ask needs a port). A listen under the default needs `net.listen`, and
   a loopback connect a `net.allow` entry, as under `net: {}`.

## What an older contract must change

- A contract with no `net:` section that needs the network: name each host under `net.allow` (`compile` and
  `tego learn` print them from a run), or write `net: {mode: open}` to keep the old behaviour exactly.
- A service on this machine counts as a destination (*added 2026-12-22*): an agent that connects to a database, a
  model server or a development server on `127.0.0.1` needs that address and port under `net.allow`
  (`net.allow: ["127.0.0.1:5432"]`), and an agent that listens on a port needs it under `net.listen`
  (`net.listen: ["tcp://127.0.0.1:8080"]`). Neither was needed while a contract with no `net:` section was open.
- A `net:` section you write replaces the default one whole, the entries it made for the `models:` hosts with it
  (*added 2026-12-22*). Where the agent connects to its model itself (capture `uprobe` or `off`), name the model's
  host and port in the section you write; under the forwarder nothing is needed, since the forwarder reaches it.
- `host_sockets: true` without `net:`: write `net: {mode: open}` beside it, or name each socket as a `unix:` entry.
- A run's `contract_hash` of a contract with no `net:` section changes, since its merged contract now holds the
  default section. A contract with a section keeps its hash.

## Consequences

- No enforcement code changed: the default reuses the restricted path every tier has carried since ADR 0018 and
  `tego/no-prod`; the open form reuses the unrestricted path. The cost is a supervisor notification per connect for a
  run that had none.
- A preset contract that names no host (`tego/no-secrets` alone, `tego/repo-only-writes` alone, `tego init` without
  `--allow-host`) now refuses every host but its model; `tego/no-prod` promises what the default gives.
- The stated limits of a `net:` section now hold for a contract that writes none, and those of the open state for
  `net: {mode: open}` alone: at tier landlock a process that made itself non-dumpable cannot listen under a section
  (GAPS C44), and the residuals of a live block under the open state (GAPS C47, OPERATIONS "Live blocks") are
  `net: {mode: open}`'s.
- Code that builds a `Contract` by hand with a nil `Net` (a probe table, a test) means `net: {mode: open}`.
- A `net:` section written later (by hand, `tego rules edit`, the dashboard's change form) replaces the default one,
  its model entries included: under uprobe or off capture such a section names the model host itself.
- A recorded contract is read with `agent.LoadRecordedBytes` (drift, `tego mcp`, the dashboard's rules view, the
  baseline fixtures): a copy with no `net:` key was written before this change and keeps its meaning and its bytes.
- `tego adopt --boundary` of a contract with no `net:` section is refused, as for any `net:` section an adoption
  cannot hold on sockets made before it; the refusal names `net: {mode: open}`. `tego watch`'s and `tego adopt`'s
  record-only contracts write `net: {mode: open}`.

## Proof

- Unit: `pkg/spec/agent` `TestNetDefault*` (the default section, its model entries, the open form, the profile and
  contradiction errors, the round trip of both through Canonical, the one-line warning), `internal/cli` compile's line
  and `--json`.
- Integration at tier landlock in the test home (`internal/runtime` `TestIntegrationNetDefault*`): with no `net:` a
  connect to an outside address is refused, `net: {mode: open}` reaches it, and a contract with `models:` reaches its
  model host.
- As root in a KVM guest on 6.17 with `bpf` in `lsm=`, tiers landlock, cgroup and bpflsm:
  `TestIntegrationNetDefaultRefusesAndOpenAllows` and `TestIntegrationNetDefaultAdmitsTheModelHostAlone` (the agent's
  own connect to a `models:` host is allowed and one to another port refused). At tier cgroup
  `TestRootRecordOffAutoRefusesADirectModelConnection` (under `net: {mode: open}` the model guard alone refuses); at
  cgroup and bpflsm `TestRootRouteChangesRefused` (the default section takes `CAP_NET_ADMIN` as a written one does).
  `test/conformance`'s cell `netdefault/connect-ip-default` holds the refusal at each tier and plane mode.

## Amendment 2026-12-24: Landlock's port 53 follows the decision on the run's resolver

Decision 1 says that name lookups work under the default section. The decision allowed them, and from Linux 7.2
(Landlock ABI 10, which decides UDP by port) Tego's Landlock layer refused some of them: it granted port 53 only when
`net.allow` had a TCP or UDP entry. A lookup sent over UDP with an address in the call goes on into the run's own
Landlock domain, so a contract that names no address could not look names up that way.

**Old behaviour.** Landlock granted port 53 when the contract had a TCP or UDP entry, whatever `net.dns.mode` said.
**New behaviour.** Landlock grants port 53 (a TCP connect, a UDP send, and a UDP bind to an ephemeral port, which some
resolver libraries make first) when, and only when, the decision allows the run its resolver
(`agent.DNSPolicy.SystemResolvers`), whatever the entries are.

| `net.dns.mode` | Entries of `net.allow` | The run's resolver on port 53 | Landlock's port 53 before | Now | Another server on port 53 is refused by |
|---|---|---|---|---|---|
| `system`, the default | no `net:` section, `net: {}` or `allow: []` | allowed, `net.resolver` | not granted | granted | the supervisor; at the root tiers the kernel programs too |
| `system` | unix sockets only | allowed, `net.resolver` | not granted | granted | the same |
| `system` | a TCP or UDP entry | allowed, `net.resolver` | granted | granted | the same |
| `off` or `broker` | none, or unix sockets only | refused | not granted | not granted | the supervisor, and Landlock |
| `off` or `broker` | a TCP or UDP entry, none of them on port 53 | refused | granted | not granted | the supervisor, and now Landlock |
| `off` or `broker` | an entry on port 53 | refused, unless the entry admits its address | granted | granted by the entry's own rule | the supervisor |
| any | `net: {mode: open}` | allowed | Landlock decides no port | the same | nobody: every destination is allowed |

A port rule names no address, so it never decides which server a run may ask. The supervisor decides each connect and
each addressed send by its address before Landlock sees it, as it did for a contract with an entry, and a refused one
does not go on. A machine with no resolver configured has the port granted and every server on it refused. What tier
landlock says of an admitted UDP send (its address is read once by the supervisor and again by the kernel, GAPS B3)
holds for these lookups as it does below ABI 10 and for a contract with an entry; the root tiers decide each send in the
kernel.

**What stays open.** A contract that writes `net.listen` without a UDP entry on port 0. There Landlock grants no
ephemeral UDP bind (enforce-landlock R22), and from ABI 10 the kernel asks for that right when an unbound socket takes a
port at its first send, so a lookup sent that way is still refused, as before (GAPS C57). Seen on Linux 7.2 with
`listen: []` and no address entry; with a UDP entry on port 0 the send passes (`TestIntegrationResolverPort`). Two
things are read from the code, not measured under a `net.listen` list: an address entry in `net.allow` does not lift the
refusal, and TCP lookups and those on a connected UDP socket pass, since the supervisor makes the connect itself.

**What an older contract must change.** Nothing. An address entry `tego rules learn` kept only for this can be removed by
hand; an older Tego still needs it from Linux 7.2.

**Proof.** Unit: `TestResolverPortFollowsTheDecision` (the table), `TestLearnedLookupContractGetsPort53`. On a real
kernel: `TestIntegrationResolverPort` (Landlock alone), `TestIntegrationLookupWithNoAddressEntry` (tier landlock) and
`TestRootLookupWithNoAddressEntry` (tiers cgroup and bpflsm), where the resolver answers and another server on port 53
gets no datagram.

## Amendment 2026-12-25: a written section that leaves the model out is said

A profile that writes any `net:` section takes the default's model entries away, and the contract's author need not
have read it: where the agent connects itself its model calls were refused, and nothing said why. `tego compile` and
the run's start now warn `model-unreached`, one line naming the file that wrote the section, each `models:` endpoint no
`net.allow` or `net.ask` entry covers, and the line to add; the contract's own section is held to the same. It holds
tier by tier, as the stall warnings do. It is not given where the forwarder carries the call (tier landlock,
`capture: forwarder`, and beside the probes for a provider whose base URL the forwarder sets), nor where an address,
a range or a port-0 entry on the port may cover the host, nor for a record-only run. Nothing a contract allows or
refuses changes. **Proof:** `TestModelUnreachedWarning`.
