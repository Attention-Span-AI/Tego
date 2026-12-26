# ADR 0161: the open deputy lives in a cgroup the pause does not freeze

Status: **proposed 2026-11-24**; its layout (the two leaves, the deputy's move, the freeze of `agent/`) **built 2026-12-18**, see the last amendment; before that a design record, not built, and the amendment of 2026-12-17 at the end: the defect is closed by another way (A) and this design stays on paper (B). It needs kernel
proof on every tier that holds opens and a guest run on both kernel generations the plane supports; none of that can be
made without a guest. Amends ADR 0041 D2 (where the deputy runs) and ADR 0128's 2026-11-21 amendment (how
the plane names it) when built.

## The defect (found 2026-10-27, `internal/runtime/livepause.go`)

`tego pause` and the dashboard's Pause freeze the run's cgroup (`cgroup.freeze` of `run-<id>.scope`, which freezes every
task in it and below). A held open (`fs.reads: held`, `gate.completion: held`) makes the agent's thread wait for the
supervisor's answer, and the supervisor completes the open through the run's open deputy, a process of the same cgroup
(`tego __open-deputy`, ADR 0041 D2, placed by the stage; named to the plane by thread-group id and start time, ADR 0128).
A freeze that lands while the deputy is half way through a request freezes the deputy too. The agent's thread then waits
in the kernel for a notification the supervisor has received (`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`), which the
freezer cannot enter, so `cgroup.events` never says `frozen`. Measured before the retries: 13 to 35 percent of pauses of a
busy held-read agent missed. Today's mitigation is up to nine 100 ms freeze attempts thawed in between, a back-off, and
no attempt while an ask waits: a miss is rare, not impossible, and a freeze attempt holds the live-block poll for up to a
second.

## What was checked in the code

- Everything that tells a run's tasks by cgroup uses the run's scope **and anything below it**: the governed-agent
  refusal (`runscope.GovernedBy`, "any cgroup below one"), `cgroup.kill`, the decision plane's slot (hooks attach to the
  scope and apply to its descendants), memory, pids and cpu limits (hierarchical), `cgroup.events populated`.
- `cgroup.freeze` is hierarchical downward too: freezing the scope freezes the children. So the deputy cannot be made
  exempt by moving it *below* the scope; it has to be in a cgroup the freeze does not reach.
- `awaitOnlyDeputy`/`onlyProcess` (`run_shutdown.go`) already read the scope's processes and its children's `cgroup.events`
  to know when "only the deputy is left", and `loopEndSettle` waits on it.
- The deputy's right to complete a held open comes from its **Landlock domain and seccomp filter**, which it carries
  with it, and from the plane's decision on its opens, which the plane makes by the cgroup the task is in.

## Design

Two child cgroups under the run's scope instead of one flat scope:

```
run-<id>.scope            hooks and limits attach here; cgroup.kill; never holds a process
  agent/                  the agent, its children, everything it runs: THE FREEZE TARGET
  deputy/                 the open deputy: never frozen
```

1. **Freeze `agent/` only.** `cgroup.Freeze` and `Frozen` take the child; `cgroup.events` of `agent/` says when its tasks
   are all frozen. The deputy keeps running, so an open in flight finishes, the agent's thread is answered, and the freezer
   can enter it. This removes the miss and the retries; a pause is one freeze and one wait.
2. **Placement.** The launcher makes both children (mkdir under the delegated scope) before the stage starts. It starts
   the stage with `clone3(CLONE_INTO_CGROUP)` as today (`internal/runtime/launch`), into `agent/` instead of the scope.
   The deputy is started by the stage as a `CLONE_PARENT` child and so is born in `agent/`; it must be moved to
   `deputy/` before the run is armed, by the launcher writing its pid to `deputy/cgroup.procs` after the deputy's hello
   (`keepDeputy`/`exemptDeputy` already run at that point, and the deputy has nothing to race yet). Whether that, or a
   launcher-started deputy placed with `CLONE_INTO_CGROUP`, keeps the identity `keepDeputy` pins (thread-group id,
   start time, unreaped zombie) is the first thing to measure. The scope has no `subtree_control`, so a non-leaf may
   keep tasks and no controller needs delegating.
3. **The plane.** Hooks attached to the scope still see both children. The deputy's slot exemption (`ExemptDeputy`: thread
   group id, start time, pid namespace) is unchanged and is checked by identity, not by cgroup, so the plane's decisions
   about the deputy's opens stay what they are: its opens meet the same plane and the same Landlock domain as the agent's
   (ADR 0128 amendment; GAPS C38).
4. **Naming.** `runscope.GovernedBy` already counts every cgroup below a run scope, so `tego block`, the dashboard and
   the governed-agent refusal need no change. The adoption scopes (`adopt-<id>.scope`) move an *existing* process tree
   and have no deputy; they keep a flat scope and freeze it as now (ADR 0055).
5. **Teardown.** `awaitOnlyDeputy` reads `agent/` for "empty" instead of "only the deputy", and `loopEndSettle` shortens to
   the agent child's `populated 0`. `cgroup.kill` on the scope ends both children.

## What is not decided here and must be measured first

- **A paused run's deputy runs.** A frozen agent sends the deputy nothing, but a request that arrives from the supervisor
  while the agent is frozen is impossible (the agent is the source). A request the supervisor is *itself* making (it
  completes only what the agent asked) cannot start, so the deputy idles. To be proved, not assumed: a stress of held
  opens against pause and resume, 10,000 pauses, zero misses.
- **Who may signal the deputy.** Today the agent shares the deputy's cgroup and non-dumpability protects it
  (the 2026-11-21 review of the deputy's exemption). In a sibling cgroup the agent still cannot trace or reach it; the signals of the agent and of every process of the run are refused as the last
  amendment says (the supervisor below Landlock ABI 6, the kernel from ABI 6; a process of the same user outside the run is
  outside the model, as before), and the launcher's `KeepUnreaped` still
  holds its pid. A deputy that ends or stops from some other cause does not hold the run's end: the launcher ends and reaps
  it once the agent has gone (`closeDeputy`), proved by `TestRootStoppedDeputyDoesNotHoldTheRunsEnd`.
- **`CLONE_INTO_CGROUP` through the user manager** and the "scope has children and tasks" rule on both cgroup v2
  mounts the supported distributions use (a delegated user scope on Fedora, Debian, Ubuntu; cgroup2 with `nsdelegate`).
- **Tier 1 and the `tegod` per-run broker** (ADR 0042) place the run's tasks themselves; the layout has to be made in the
  same place for the root tiers and for the user tier.

## Proof owed (a guest; not run here)

`test/vm` rows for the user scope and for root tiers 2 and 3: layout present (`agent/`, `deputy/` under the scope); 10,000
pause/resume cycles against a held-read agent with no `pause-failed` line; the plane still refuses the deputy's opens it
refused before (`denywrite-held/write-hard-link-alias`, GAPS C38) and the agent's `recvmsg` of a control message; a kill of
the deputy by the agent; `tego stop` ends both; the dashboard and `tego status` show the run in both children; adoption
unchanged. Unit tests to add with the build: the freeze targets the child (fake tree), the teardown wait, the layout
creation and its failure (a run is refused before `run_start`, fail closed, as an unplaceable deputy is today).

## Amendment 2026-12-17: option A is built; this design (B) stays on paper

[Superseded in part by the amendment of 2026-12-18: the deputy now is moved, and the drain below is still how a pause waits for calls in flight.] The defect is closed without moving the deputy. A pause now drains the supervisor first (`supervisor.Loop.Quiesce`,
`internal/runtime/livepause.go`):

1. The gate and the one RECV of the supervisor are a single step under one mutex. Once `Quiesce` holds the gate, no RECV
   is made until the resume: a worker that was in poll finds the gate closed and returns without one.
2. A count of received, unanswered notifications goes down once, at the answer: after the ioctl that sends it returns (the
   plain send, and the three ADDFD|SEND deliveries, each one ioctl), and where a notification is marked gone or detached.
   `finish` is the backstop. The lines a handler writes after the answer do not hold the drain.
3. `Quiesce` waits until the count is 0, for 700 ms. Then one freeze write, and a wait for the
   confirmation; both inside today's one second. The gate stays closed until the freeze is confirmed, or thawed, and only
   then does the supervisor receive again; if the thaw write itself fails the gate reopens with the freeze still written
   (closing it for ever would hang the agent for ever), and the next attempt writes the thaw before anything else. A notification not yet received waits interruptibly in the kernel, so the freezer
   takes its task; the call restarts after the thaw with a new notification.
4. Nothing is frozen while a request is in flight. A drain that cannot finish is `pause-failed` once and the launcher's
   back-off (2 s to 30 s) tries again. A request waiting for a person is not waited for beyond the drain bound: today's ask check runs at the
   entry, on every wake of the drain and at its end, so an ask that starts during a drain is noticed at 700 ms at the latest, and the pause is put in force when the person answers, as before. A call decided
   by a standing answer does not fail a pause. A run with no supervisor (an adopted scope) keeps the attempt loop.

This needs no change to where the deputy lives, to its pinned identity or to the plane's exemption, and works on a
kernel with and without `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, which a freeze used to make dangerous (it withdraws a
received notification, so a call the supervisor had already carried out could run a second time). The record is
unchanged: fewer `pause-failed` lines, none in a different order.

What it does not do, stated plainly: an agent can keep a pause from taking for as long as it holds one call (a FIFO open
with no writer, a connect to an allowed host that drops packets, a request waiting for a person); the record says
`pause-failed`, the pause takes when the call ends, and `tego stop` still ends the run. The deputy's own uninterruptible
wait (a stalled network file system) still holds a freeze, which design B would not. While a pause that cannot drain is
tried, the agent's checked calls wait up to 700 ms per try. A call the freeze interrupts restarts unseen unless a signal
handler without `SA_RESTART` is pending at the thaw, when it returns EINTR (it did not run). A freeze made outside Tego
does not drain. A freeze that is not confirmed in its wait (what is left of the pause's second, at least 300 ms) fails the pause
once like a drain that times out; with a fixed 300 ms wait that was 10 of 1,000 pauses on a host under heavy load,
none over a request in flight, and none unloaded. The claim is for x86_64. B is the next step only if a guest row shows a miss A cannot explain.

## Amendment 2026-12-18: the layout is built; the pause is still the drain

A launched run's scope now has the two leaves of the design: `agent/`, which the stage is cloned into, and `deputy/`. Built as
designed, with these differences found in the code and measured in guests:

- **The deputy is moved, not born in its leaf.** A clone that starts a child in a given cgroup is refused when the child
  must also be the launcher's own child (the deputy's `CLONE_PARENT`), so the stage starts the deputy as before, in `agent/`,
  and the launcher writes its pid to `deputy/cgroup.procs` once, after its hello and before the run is armed, then reads the
  move back from `/proc` (every thread of it) and from both leaves' `cgroup.procs`. The pid, the start time and the unreaped
  pin are read again after the move and must be the same. A move that fails or reads back wrong ends the deputy and takes the
  deputy-did-not-start path: a run that holds its reads is refused before `run_start` (exit 125), a gate-only run degrades,
  said in a warning.
- **The scope's own `subtree_control` is never written**, so a process may sit in a leaf. Limits, `cgroup.kill` and
  `populated` are the scope's and cover both leaves. A run adopted by `tego watch` stays one flat cgroup.
- **A pause freezes `agent/` only**; the shutdown wait, the live loop's end, the process tree named in `run_end`, `tego
  status`, the MCP holder search, the forwarder's peer admission and the TLS source's own-cgroup test read `agent/` (or take
  the leaves' ids); the final wait for the scope to empty stays on the scope, since the deputy's late opens still produce samples.
- **Every line of the record names the scope's cgroup id**, whichever leaf the kernel saw the task in: the pipeline's first
  stage maps both leaf ids to the scope's. A run that is never paused writes the same lines as before: the record's shape (kinds, keys and order, with the values
  that differ from run to run replaced) was compared between the two builds in a guest, and `TestIntegrationRecordShape`
  holds that no payload carries a leaf's id.
- **The deputy has a process group of its own**, and a signal or a priority, scheduling, affinity or I/O-priority change the
  agent aims at a process in `deputy/` is outside the run for the supervisor's signal and process-scope decisions, refused and
  recorded with the existing lines below Landlock ABI 6, where the supervisor decides signals (enforce-landlock R7); it
  decides the changes of priority and scheduling at every ABI. From ABI 6 (Linux 6.12) the kernel decides signals: the deputy
  shares the agent's domain, so after `spawnDeputy` and before the filter the stage restricts itself once more with a
  ruleset that scopes signals and handles no network access (`stage.scopeSignals`). It handles one file right, reparenting,
  and allows it beneath the root directory: Landlock denies a rename or a link into another directory in every layer that does
  not allow it by a rule, listed as handled or not, so a layer without that rule would take every such call away from the
  agent whatever the run's own ruleset allows (ADR 0113's terminal layer is built the same way, with the same rule on the same
  inode and so the same coverage: a disconnected directory is not beneath the root and stays refused). `TestSignalScopeLayerKeepsReparenting` applies the
  layer in a child over a domain that grants reparenting on two folders and not a third, and fails when the rule is missing or placed elsewhere. The agent's domain is
  then nested beneath the deputy's, the kernel refuses the agent's signal to the deputy (the kill family, a file owner's
  SIGIO, a ptrace attach) with EPERM, and the supervisor sees none of these calls, so no `signal-scope` line is written for
  them. The deputy's own file rules are the ones it had, and the agent's are unchanged; the layer takes one of the sixteen
  layers a task may stack, and the agent cannot take it off (a Landlock layer only stacks). At every tier the agent's
  domain already scopes signals from ABI 6 (the root tiers install tier landlock's ruleset), so the new layer changes one
  thing only, the agent's signals to the deputy; signals to processes outside the run are decided as before, at every tier,
  with or without a deputy. Measured by a guest probe on Ubuntu 25.10 (ABI 7, row X10, 2026-12-18: every signal route refused, the agent and
  its own children still signal each other, the files a domain allows still open; row X10b, 2026-12-18: a rename, a link and an exchange across directories the first domain
  allows still work through the layer, and the ones it does not allow are still refused); the agent's refusals at both ABIs are
  tested by `TestIntegrationAgentCannotStopTheDeputy` and `TestRootAgentCannotStopTheDeputy`.

What this does not change: the pause is still the drain above, so a call in flight still delays it and a drain that times out
is still `pause-failed`. What it gives alone: a deputy request abandoned in an uninterruptible wait no longer holds a freeze,
the shutdown wait has no poll, and the holder search no longer meets the deputy.
