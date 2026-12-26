# ADR 0176: an allowed host name keeps the addresses of its earlier answers for five minutes

Status: **accepted 2026-12-25** (proposed 2026-12-19); built, proved by unit tests on the host and by a run in a guest at
each tier (see Proof). Changes what SEMANTICS §5 says a host-name entry admits ("hosts resolve at compile
time and re-resolve on TTL in the launcher"): until now an entry admitted the addresses of its latest answer only. No
contract key, no record field, no kernel map and no row format changes. Public issue 188.

## Context

A rules file allows a host by name, for example `tcp://api.example.com:443`. During a long run a connection to that
host is refused now and then. People work around it by allowing the provider's whole address range beside the name: a
`/20` is 4,096 addresses on port 443, whoever holds them, to quiet one refusal.

How a name becomes addresses. Tego looks a host entry up when the run starts and again every 60 seconds (a fixed
interval: Go's resolver gives no record TTL), checked every 5 seconds, each lookup bounded at 3 seconds. Until this
decision a successful lookup **replaced** the entry's addresses (`internal/platform/dns`, `Set.Refresh`). A lookup that
fails keeps what the entry had (supervisor R8a), and `net.dns.max_stale` bounds for how long.

The run's programs do their own lookups, through the machine's resolvers, which every tier lets them reach on port 53.
Tego does not see those answers. So a program and Tego can hold different addresses for one name, in two ways:

1. **An address Tego had and dropped.** The program looked the name up, or took it from a cache or a connection pool,
   while the name answered address A. Tego's next lookup answered B and replaced A. The program connects to A and is
   refused, on a name the rules allow.
2. **An address Tego has not seen yet.** The program's lookup got a newer answer than Tego's last one. Tego admits it
   only after its own next lookup, and only if that lookup returns the same address.

`TestRotatingNameKeepsTheAddressOfItsEarlierAnswer` (`internal/platform/dns`) shows the first with a resolver whose
answer rotates: before this decision the address lookup N answered was admitted, and refused after lookup N+1.

Every reader of the table follows the same list, so every tier showed it: the supervisor's connect and datagram
decision (`Set.Match`), the search for a second entry that admits an address (`Set.Refreshed`), the names a `net to`
gate rule is scored on (`Set.GateHosts`), and the kernel rows of tiers `cgroup` and `bpflsm`, which the run's DNS worker
rewrites from `Set.Refreshed` after each lookup (`RefreshNet` deletes the rows the new table no longer produces).

The product already does the other thing where the list refuses: the `models[]` guard adds each answer to the ones
before (up to 4,096 addresses), and a live block or a fence entry on a host name holds every address its lookups
answered (up to 64). For a list that refuses, holding more is the careful side. For a list that allows it is the
other side, which is why this needs a bound.

## Decision

1. **A host-name entry admits the addresses of its latest answer, as before, and each address of an earlier answer
   for five minutes after the last lookup that answered it.** Lookups are a minute apart, so an address stays for about
   four minutes after the lookup that stopped answering it, and never more than five after one that did.
2. **The time is judged at each decision,** on the launcher's clock, the one the 60-second interval and `max_stale`
   are counted on. It does not wait for the next lookup: a connect one second past the five minutes is refused, whether
   or not a lookup ran in between.
3. **Two caps.** One entry holds at most 32 addresses of earlier answers, and one run at most 256 over all its
   `net.allow` entries and the entries its MCP servers' `url`s derive, which are one list (its `net.ask` entries are a
   list of their own, with their own 256). Past either, the addresses answered longest ago are dropped first. The
   latest answer is never dropped and is not counted, as before.
4. **`net.dns.max_stale` tightens it and nothing loosens it.** A contract that bounds how long an answer may be used
   past its interval gets the same bound here: an earlier address is admitted for the interval plus `max_stale` after
   its last answer, when that is less than five minutes. With `max_stale: 0s` that is 60 seconds after its last answer,
   a few seconds after the lookup that dropped it. There is no key that makes the time longer.
5. **An earlier address is held to every check a latest one is.** The classes a host name never admits (loopback, the
   metadata endpoint, this host's own addresses, a private address after a public first answer; agent-contract R18) are
   judged at each decision and when the kernel rows are written, for every address the entry holds. A refusing entry
   that covers the same destination still decides. A live block on the host name still refuses by the name. A `net to`
   gate rule still sees the name. When two names hold one address, the entry whose latest answer holds it is matched
   before one that holds it only as an earlier answer, so the record's `host` and a live block by name follow the name
   that answers the address now; an earlier answer decides only an address no latest answer holds.
6. **Which entries.** Every host name of `net.allow`, the entry an MCP server's `url` derives, and every host name of
   `net.ask`, where the effect is that a person is asked about an earlier address instead of the connect being refused
   unasked. A literal address or a range is the contract's own text and has no answers. The `models[]` guard, live
   blocks and fence entries keep what they did. The guard's own lookups go through the same kind of set, which now
   hands it earlier addresses too, and that changes nothing it refuses: after every lookup it adds each address the
   set hands to all it already holds (`internal/runtime/supervisor/models.go`, `refresh` and `union`), so an earlier
   address is one it added when that address was the latest answer. This is read from the code; no test compares
   the two. A set built anew, for a run adopted from disk or a table restored, starts with no earlier addresses: the
   rule table has no place for one, and the resolution time they are counted from is never written to disk, so a
   table read back keeps none of its first answer either once a lookup replaces it
   (`TestAnAnswerOfUnknownTimeIsNotKept`). Such a set admits less, not more.
7. **A failed lookup renews nothing.** It keeps the latest answer, as before (R8a). The earlier addresses run out on
   their own time.
8. **Every tier follows the same list.** At tiers `cgroup` and `bpflsm` the kernel rows hold the earlier addresses too,
   so a connect the supervisor admits and relays is admitted by the row. The supervisor, which decides every connect and
   send it sees at every tier, applies the five minutes exactly. A row is removed at the DNS worker's next pass after the
   time is up: within 5 seconds, later while that pass's own lookups wait on a resolver that does not answer (3 seconds
   for every four names due), or while the rows cannot be rewritten: a `RefreshNet` that fails (a full map, a `bpf(2)`
   error) leaves the row in place past its time, and the worker warns in Tego's own log and tries again at every pass,
   as it already does for an address a lookup dropped. On the paths the rows decide without the supervisor (GAPS C47,
   and the `io_uring: true` residual in SEMANTICS §5) an earlier address is therefore reachable for that much longer.
9. **The record does not say which answer an address came from.** A net line names the entry (`rule`), its `host` and
   the address (`dst`), as before. Marking a connect that an earlier answer admitted needs a new optional field on the
   net line, and the kernel's own lines at the root tiers would need it from the row. That is not added here.

## The cost, in plain words

An address stays reachable on the entry's port for up to five minutes after the name stopped answering it. Before, that
time was the gap between two lookups, about a minute.

- If the address passes to someone else within those minutes (a released cloud address, a CDN node reassigned), the run
  can reach whoever holds it now, on that port, under the name's entry. The range people wrote beside the name allowed
  that for 4,096 addresses for the whole run.
- If another name's `net.ask` entry now answers that address, a connect to it is allowed under the first name without
  asking, for those minutes: an allow entry is matched before an ask entry.
- A name whose answers Tego's resolver returns can already put any address outside the refused classes into the entry;
  an answer has no size limit. This adds at most 32 addresses per entry to that, for five minutes each.
- At tiers `cgroup` and `bpflsm` each earlier IPv4 address costs up to four rows of the machine's 4,096-row exact map
  (TCP and UDP, the IPv4 key and its IPv6-mapped twin; two for a `tcp://` entry, half that for IPv6): at most 1,024
  rows per run. A table that no longer fits the map fails `RefreshNet`, as before, and the rows then stay as they
  were; the per-run cap bounds what this decision can add towards that. The map is one for the whole machine, shared
  by every run on it, so one run's earlier addresses count against the rows every other run can have.
- The clock stands still while the machine is asleep, here as for the 60-second interval and `max_stale`: after a
  resume an earlier address has the rest of its five minutes.

## What this closes and what it does not

It closes the first race for any program that connects within about four minutes of its own lookup: a resolver cache,
a runtime's address cache, a connection pool that dials a remembered address again.

*(The second race: closed for most names by the amendment of 2026-12-25 at the end.)*

It does **not** close the second race. Nothing in the product does today: no lookup is made when a connect misses, the
programs' own answers are not seen, and the DNS broker (`net.dns.mode: broker`) does not pass its answers to the
entries. What remains:

- A name whose new address reaches a program before Tego's next lookup is refused until that lookup: up to 60 seconds
  plus the 5-second check plus the lookup. A retry after that passes if Tego's lookup returned the same address.
- A name that answers each lookup with a different part of a large pool (object stores, some CDNs) can give a program an
  address none of Tego's lookups returned. Keeping five minutes of answers raises the odds and promises nothing. Such a
  service still needs its published range in the contract.

## Options considered

- **Look the name up again when a connect misses, before refusing.** It cannot close the first race: an address the
  name no longer answers is not in a new answer. It closes the second only when the launcher's lookup returns what the
  program's did. The miss carries an address, not a name, so every host entry on that port is looked up. The cost lands
  on the connect path: a miss is decided in about 0.25 µs (measured, 20 host entries); one lookup through Go's resolver
  took 10 to 26 µs for a name the hosts file answers with no packet sent (measured), a network round trip for any other
  name (not measured here), and up to the 3-second timeout, during which one of the supervisor's four workers is held
  and the refused call waits. A name is looked up at most once in 30 seconds, so for 30 seconds after each lookup a
  miss would still be refused with none. And an agent could then make the launcher look names up by connecting to
  addresses the rules refuse. Marking the names due for the worker's next pass, without holding the connect, has none
  of these costs and is a possible later step for the second race; it is not part of this decision.
- **Keep every address for the whole run,** as the refusing lists do. On an allow list that is reach that only grows,
  with no time after which a stale address is gone.
- **A contract key for the time.** `max_stale` already lets an author tighten it. A key to lengthen it would let a
  contract widen what a name admits beyond a stated number; nobody has asked for one.
- **A deadline per address in the kernel rows,** as `max_stale` has per entry. It would remove the one-pass
  difference of decision 8. It needs a time per address in the rule table the rows are built from and a change to the
  row builder; left for a later step if the difference matters.
- **Shorter lookup intervals for names seen to rotate.** Narrows both races and doubles lookups; does not help a
  program that holds an address longer than the interval. Not done.

## Numbers

- Five minutes: one lookup interval (60 to 65 seconds) to learn that a name moved, plus about four minutes for a
  program to use what it resolved. How long real programs hold an address was not measured here. Recalled, and not
  checked for this decision: a runtime's own address cache is 30 to 60 seconds, and a resolver's cache follows the
  record's TTL, which services that rotate set between a minute and five. A program that dials an address more than
  about four minutes after Tego last saw it is still refused.
- 32 per entry: four earlier answers are alive at any moment (60-second lookups, five minutes), so the cap is reached
  only by answers of more than eight addresses that change completely every minute.
- 256 per run: bounds the rows of the cost above at a quarter of the machine's map.
- How often real answers change (measured 2026-12-19, after the decision; one machine, one resolver, a lookup every
  15 minutes for 16 hours, 66 lookups of 43 names). Several answer one address per lookup from a small pool and
  change at most lookups: `github.com` 48 changes in 65 (six addresses, each answer one of them), `api.github.com` 51,
  `api.githubcopilot.com` 51, `proxy.golang.org` 60 (nine sets), `api.stripe.com` 50 (four sets); two content
  networks answered a new set of twelve at every lookup. Many did not change at all: `api.anthropic.com`,
  `mcp.slack.com`, the npm, PyPI and crates registries. So the address a program resolved a minute ago is often not
  the one Tego's last lookup returned (the first race), which is what this decision is for. The fifteen-minute step
  says nothing about how fast within a minute an answer moves, and nothing about the second race.
- `Match` over 20 host entries of four addresses, none holding an earlier address: 269 ns a hit on the last entry and
  210 ns a miss before, 317 ns and 265 ns after (medians of nine runs each, the two builds in turn, on a machine under
  load: the direction is sure, the sizes are rough). The decision costs each connect about 50 ns.

## Proof

Unit tests. With the keeping taken out of the build (`go test -overlay`), every test below fails but
`TestAnAnswerOfUnknownTimeIsNotKept`, `TestMatchReadsEarlierAddressesDuringRefresh`,
`TestALiveBlockOnTheNameThatAnswersASharedAddressRefusesIt` and `TestOneAddressOfAHostEntryCostsTheRowsADR0176States`,
which do not need it; with one bound taken out at a time (no time limit, the time read only at a lookup, `max_stale`
not applied, no cap on an entry, no cap on a run), the test of that bound fails.

- `internal/platform/dns`: `TestRotatingNameKeepsTheAddressOfItsEarlierAnswer`,
  `TestAnEarlierAddressIsRefusedAfterFiveMinutes` (to the second, with no lookup in between; an address answered again
  gets its time from that lookup), `TestAnEntryHoldsAtMostThirtyTwoEarlierAddresses`,
  `TestARunHoldsAtMostItsCapOfEarlierAddresses`, `TestMaxStaleBoundsAnEarlierAddress`,
  `TestAFailedLookupRenewsNoEarlierAddress`, `TestRefreshedHoldsEarlierAddressesUntilTheirTime` (what the rows are
  written from, the resolved-address check included), `TestGateHostsNamesTheEntryOfAnEarlierAddress`,
  `TestAnAnswerOfUnknownTimeIsNotKept`, `TestMatchReadsEarlierAddressesDuringRefresh` (a stored list is never
  written again: under the race detector, and in a plain run by what each replaced snapshot still holds),
  `TestASharedAddressIsMatchedToTheNameThatAnswersItNow` (decision 5's order of entries).
- `internal/runtime/supervisor`: `TestConnectToAnEarlierAddressOfARotatingName`. The connect is made and recorded under
  the entry; an earlier address in a refused class is refused under the entry's name; past the time the connect is
  refused `unmatched`. `TestALiveBlockOnTheNameRefusesItsEarlierAddress` and
  `TestALiveBlockOnTheNameThatAnswersASharedAddressRefusesIt`: a live block on the name refuses a connect to its
  earlier address, and to an address it answers now that an entry declared before holds as an earlier answer.
  `TestAnAskNamesEarlierAddressIsAskedAbout`: a person is asked about a `net.ask` name's earlier address, and past its
  time the connect is refused unasked. `TestAnAllowNamesEarlierAddressComesBeforeAnAskNamesLatest`: the cost of the
  second bullet under "The cost", and that it ends with the five minutes.
- `internal/runtime`: `TestTheTiersRowsHoldAnEarlierAddressUntilItsTime`. The table handed to the tier holds the earlier
  address, and after its time the table without it is handed, while every lookup since has failed.
- `internal/runtime/enforce/cgroup`: `TestOneAddressOfAHostEntryCostsTheRowsADR0176States`, the rows per address of
  the cost's fourth bullet.

Run in a guest (2026-12-20, Ubuntu 25.10's 6.17 kernel, as root, `TestHostNameEarlierAddressesOnRealKernel` in
`internal/runtime`): a governed run at each tier (`landlock`, `cgroup`,
`bpflsm`), with a DNS server of the test's own, at a loopback address and a resolver file bind-mounted over
`/etc/resolv.conf` in the launcher's mount namespace, whose answer for the run's name is the next of eight addresses at
every lookup Tego makes, a listener at each address, and a contract `net.allow: ["<name>:18443"]` on a name under
`.localhost` (the one kind of name that may hold a loopback address, agent-contract R18). The agent's program asks the
same server for the name by a query of its own, which gets the address of Tego's latest lookup, and holds it. After
Tego's next lookup answered another address, the connect to the held one was allowed under the entry (the ledger's `net`
line, `rule net[<name>:18443]`, `host` the name) and the listener there heard it; after its time (five minutes at tier
landlock; at tiers cgroup and bpflsm `net.dns.max_stale: 60s`, which is 120 seconds) the same connect was refused
(`unmatched`, `net-not-allowed`) and its listener heard nothing more, while a connect to the latest answer still went
through; a listener at an address the name never returned heard nothing, and each connect to it was refused the same
way. Held, refused and never-returned lines are all in the run's own ledger. With the keeping taken out of the build
(`go build -overlay`, the earlier answers dropped at each lookup) the first connect to the held address is refused and
the test fails there, at every tier. The test passed in both builds of the root suites on both boots of the guest
(`lsm-bpf`: all three tiers; `default-lsm`: landlock and cgroup, with bpflsm skipping as the boot has no `bpf` in
`lsm=`); it takes five minutes (tier landlock's wait).

Not proved:

- Which of the two kinds of refusal, the supervisor's or the kernel rows', stopped a connect at tiers `cgroup` and
  `bpflsm`: the ledger line is the same, and the guest run did not read the rows. The rows' own part (an earlier
  address held in them until the worker's next pass after its time, at most 5 seconds late) rests on the unit tests
  above; the guest run shows the connect as a whole.
- The five minutes were run at tier `landlock` only; the two root tiers ran the two minutes that `max_stale: 60s` gives.
- Which of the two races a real refusal was was not measured. How often a real service's answer changes was, after
  this decision, by a separate watch (below).
- The row count in the cost is the row builder's, shown by a unit test, not counted in a kernel map.
- The claim about a sleeping machine is read from Go's clock (a monotonic reading that does not run in suspend), not
  tried.

## Amendment, 2026-12-25: an address Tego does not know yet is looked up before it is refused

This closes the second race of the Context for every name whose resolver gives Tego the answer it gave the program. It is
the first of the "Options considered", which this ADR put off.

**Why now.** With rules that allow `github.com:443`, one `curl` every 10 seconds was refused in 17 of 24 tries in a run of
the released build. The machine's resolver caches the name's one address for its TTL and takes another of a small pool
after it; the program asks at the moment it connects, and Tego had asked up to a minute before. Five minutes of earlier
answers do not hold an address that has not come yet.

**What is done.** A connect, a UDP connect or a send that no entry admits, on a port and protocol that a `net.allow` or
`net.ask` entry gives a host name, is a *miss*. A miss has the names of that port looked up at once, waits for the
answers, and is then decided once more by the ordinary code.

1. The wait returns no verdict. The rules, the live blocks, the `models[]` guard, the classes a host name never admits and
   the addresses are read after it, as for a connect that arrives then. Still a miss: today's refusal, with today's words.
2. What is looked up is the contract's own names. Nothing of the refused address, and nothing the program wrote, reaches a
   resolver; a program chooses only when.
3. Not a miss, and refused at once: an address a live block names, one of a class no such name of the port admits, a port
   no entry gives a name, any refusal for another reason, and an `--observe` run, which refuses nothing.
4. An answer becomes the name's latest in every list that names it (`net.allow`, `net.ask`, the guard's), as an ordinary
   lookup's does, and the five minutes and the caps of 32 and 256 are unchanged. On a port of a `models[]` guard's name
   the guard decides first: its names on every port of the names looked up are looked up in the same round, and no answer
   of the round is written before theirs have come or have not come in the round's 2 seconds. A guard's name whose last
   lookup got no answer in a second is still asked and not held for: the round then writes what it has, and the guard
   decides with the addresses it held. The ordinary lookups of the allowed names look the guard's names up beside them and
   wait for them in the same way. Two lookups of a name can overlap, and the first to begin can be the last to end: its
   answer is then held as an earlier one, in every list, and not dropped. So an address that a model's name and an allowed
   name both answer is the model's before it is the other's, but for a model's name that nobody answers.
5. At tiers `cgroup` and `bpflsm`, which need root, the kernel's rows are rewritten before the waiting connect is decided
   (`dns.Again.Read`), so a connect the supervisor lets on is one the rows admit.
6. A name lookup's address probe (ADR 0041, `net.lookup-probe`) of an address Tego does not know yet is a miss of the
   names the port allows over TCP, and is a probe after it.
7. The record has the connect's own line and no new kind: no existing one is about a lookup of Tego's own.
8. A datagram that waited is refused (`datagram-changed`) when the program has meanwhile changed the address or the
   control messages the kernel would read: they are read once more before the send goes on. The moment between that read
   and the kernel's own stays, as for every datagram the supervisor continues (R13b).
9. The refusal's words say why the address is not known: Tego's lookups did not return it, had not ended (too slow, past
   the places below, cut short by a pause), or were used up for the minute.

**Tego asks first.** A lookup after the miss cannot bring an address that the resolver gives once. Measured in a guest on
2026-12-25 (Ubuntu 24.04, `github.com`, a request every 10 seconds): the first asker after the end of a TTL was given
140.82.112.4, Tego some milliseconds later and everyone for the next minute 140.82.114.3. The caches on the way do not keep
that first answer. Of three runs side by side for 4 minutes the one without this amendment had 4 of 24 requests refused,
and the two with the lookup after a miss 0 and 2, the two when `curl` was that first asker. So the names are also looked
up when a program is about to ask:

1. The moment is the connect or the addressed send that `net.resolver` admits. The contract's names whose last answer is
   old enough are looked up, and the notification waits for the answers. The program is then given an answer Tego has, or
   a later one that the resolver goes on giving, which the lookup after the miss gets too.
2. Tego does not read the question. The names are those of `net.allow`, `net.ask`, the guard and the MCP servers' `url`s,
   all of them, whichever name the program asks for.
3. The question waits 250 milliseconds at most, on none of the four workers, and not at all for a name whose last lookup
   failed. After the wait it is decided once more, so a live block that landed meanwhile refuses it.
4. Starting the lookups without waiting for them does not do: the program's question mostly arrives first. Measured on
   2026-12-25 at tier landlock with a stand-in resolver that gives one address once (`TestIntegrationTegoAsksBeforeTheProgram`
   with 20 rounds; other work on the computer, load 12 to 21):

   | Resolver answers after | Refused with the wait | Refused without it | The question waited (median, longest) |
   |---|---|---|---|
   | at once | 0 of 20 | 17 of 20 | 0.5 ms, 0.9 ms |
   | 20 ms | 0 of 20 | 14 of 20 | 20.9 ms, 22.6 ms |
   | 300 ms | 0 of 20 | 16 of 20 | 251 ms, 253 ms |

   In the last row the wait is over before the answer. The resolver had Tego's question first all the same.
5. A contract without a host name, a model's included, `net.dns.mode: off` and `broker`, and an `--observe` run do nothing here. The record
   says nothing of it.

**The bounds** (`internal/platform/dns/again.go`, `internal/runtime/supervisor/lookagain.go`):

| Bound | Why this much |
|---|---|
| 2 seconds a wait for a miss | a resolver on the machine or its network answers in milliseconds; two seconds is under the connect time-outs people write (the refused `curl` above had 5) |
| 250 milliseconds a wait for a question | it delays each question of a slow resolver, needed or not |
| one lookup of a name in 2 seconds for a miss | no shorter than a wait, so a name is not looked up twice at once for misses |
| for a question: a name whose answer has changed in this run after 2 seconds, any other after 5 | most names never change; see the cost below |
| 30 rounds in any 60 seconds for misses and 30 for questions | one in two seconds on average, whatever the run does; the two are counted apart, so questions cannot use up the lookups of a miss. The rounds are the run's, over all its ports |
| 1,200 lookups in the rounds of each kind | thirty rounds of forty names. Without it a thousand names would cost the resolver 30,000 a minute. The names looked up longest ago come first, and one that a round's 2 seconds did not reach is due again at once, so each of a thousand has its turn within seconds |
| 8 destinations waited for at a time, and 48 calls in all | connects to one destination share its place, so forty at once to one new address all wait. Each wait holds a goroutine, a duplicate of the program's socket and one of the 64 standby workers, of which 16 are left for the relays and the questions to a person; what is past either is decided as it stands. None waits on one of the four workers, so the rest of the run goes on |
| 60 seconds for an address the round did not bring | the ordinary interval; without it a program that tries one refused address in a loop would wait each time |
| no wait for a name whose last such lookup got no answer in a second | it is still looked up, after the others, and waited for again once it is answered; a dead resolver costs one connect 2 seconds and not each |

**What asking first costs.** Every question of the program has all names of the contract that are due looked up, two
queries each. On a clock of the test's own, ten names of which two change, all lookups of Tego's counted, the ten a
minute of the ordinary refresh with them (`TestWhatAskingFirstCostsAndMisses`):

| The program asks about every | Its questions a minute | Tego's lookups a minute | Its requests to a changing name refused |
|---|---|---|---|
| 0.2 s | 300 | 133 | 0.3 in 100 |
| 1 s | 60 | 137 | 0.7 in 100 |
| 3 s | 20 | 112 | 0.4 in 100 |
| 8 s | 7 | 77 | 0 of 454 |
| 30 s | 2 | 28 | 0 of 126 |

With all ten changing it is at most 300, ten names in thirty rounds; misses have as many of their own. A resolver that
keeps answers takes most of these from memory; one that keeps nothing passes them on. A real
`npm install` of 130 packages asked the resolver once in its 7 seconds (counted with `strace` on 2026-12-25), so ten names
cost it ten lookups, what the ordinary refresh does every minute; that is more than the program's own one. It is not less
because Tego does not know which name the program wants.

**A non-blocking socket waits too.** A connect held for `net.ask` is held whatever the socket's flags are, and here the
reason is stronger: `curl`, git, Node, Python's `asyncio` and Go all connect without blocking, and most take a refusal as
final, so refusing these at once would leave the case above as it was. The cost is that a program with one event loop
stands still for the time of the lookup. Measured on 2026-12-25 (tier landlock, one connect on a non-blocking socket, a
stand-in resolver that answers after the time given; one run each, with other work on the computer):

| Resolver answers after | `asyncio` | Node | Go, one processor |
|---|---|---|---|
| at once | 0.8 ms, loop still 1.8 ms | 2.8 ms, 3.9 ms | 0.8 ms, 1.8 ms |
| 20 ms | 21 ms, 23 ms | 24 ms, 25 ms | 21 ms, 8 ms |
| 300 ms | 302 ms, 302 ms | 305 ms, 305 ms | 302 ms, 7 ms |
| never | refused after 2.0 s, 2.0 s | refused after 2.0 s, 2.0 s | refused after 2.0 s, 6 ms |

The second number is the longest time another task of the same program did not run. Go starts another thread.

**What a batch does.** `sendmmsg` names up to a thousand destinations in one call and is answered whole; it makes the names
due and does not wait. Sent again, it finds the addresses. A batch of questions to the resolver starts the lookups ahead
and does not wait either.

**What is still refused.** An address Tego's own lookup does not get:

- the resolver's once-given answer, when the program was given it all the same: it asked within the 2 or 5 seconds a name
  rests, past the 30 rounds, or without a connect or an addressed send that Tego sees (a socket to the resolver it keeps
  open, `systemd-resolved`'s own unix socket, a DNS server the contract allows by its own entry);
- one of a large pool of which every caller is given another. The lookup after a miss is one more try and no more.

On a clock of the test's own, with a seeded choice of addresses,
200 connects ten seconds apart (`TestTheShareOfFirstConnectsThatPass`):

| The name's addresses | First connects made before | After |
|---|---|---|
| a caching resolver, one of 8, another every 20 seconds | 102 | 200 |
| a caching resolver, one of 64, another every 20 seconds | 27 | 200 |
| no cache: every caller another one of 64 | 13 | 51 |

**What an agent can do with it.** It can have the contract's names looked up at times of its choosing, in 60 rounds a
minute: 30 for refused addresses and 30 for its questions. Whoever sees the resolver's traffic sees the times; the names
are the same as ever. It can fill the eight places, which puts its own run's other misses back to what they were. It can
have a rotating name's addresses collected faster, up to the same 32 and 256, each one an address the allowed name
answered; the 32 then hold a shorter time than the five minutes.

**Proof.** `internal/platform/dns`: `again_test.go` (the bounds, the order of the lists, a round's end, a guard's late and
silent names). `internal/runtime/supervisor`: `lookagain_test.go` (each kind of miss and each refusal that is none; a
silent resolver; the places and the waits; the run's end, the process's death, a pause, a live block, a model's address and
a private address while a connect waits; 10,000 refused addresses in a minute: 31 rounds in 60.155 seconds; what an
admitted connect allocates is unchanged) and `lookahead_test.go` (asking first, its cost and its bounds; forty connects at
once to one new address; a datagram changed while it waited). `internal/runtime`: at tier landlock
`TestIntegrationAnAllowedNamesNewAddressIsReached`, where 6 of 6 connects were refused before and 6 of 6 are made now, and
`TestIntegrationTegoAsksBeforeTheProgram`, 3 of 3 and 3 of 3; `TestHostNameNewAddressOnRealKernel` at every tier as root.
