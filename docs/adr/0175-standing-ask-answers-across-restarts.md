# ADR 0175: standing ask answers across an agent's restarts

Status: **accepted 2026-12-25** (proposed 2026-12-18); built, proved on the host at tier landlock and in guest rows (see
Proof). Amends ADR 0054 decision 2 ("an answer given `--always` stands for the rest of the run") only for a contract that
sets `ask.remember`. Record revision stays 43, which no release before v0.2.0 carries: four optional members are added to
it (decision 7).

## Context

A person's `approve --always` or `deny --always` lives in the broker's memory and ends with the run (ADR 0054). An agent
deployed to run all the time ends its runs by `record.max_run_bytes` (exit 124), by a crash or by the planned restart, and
its unit starts the next run: the person is asked again for everything they answered `--always`. Budgets already carry
across restarts (`limits.window`, ADR 0165) from the agent's own ledgers, verified against `chain.log`. The question is how
a later run may take a person's answers the same way without ever allowing what the person did not answer `--always` to,
for this agent, under this contract, or after they took it back.

## Decision

1. **A contract opts in with `ask.remember: <duration>`**, from 1 minute to 30 days, never longer than the machine's
   `retention` (a run is refused, exit 125 `[ask-remember]`, if it is). Without the key nothing changes: answers end with
   the run, and no line of the record holds a member this ADR adds. Every word that said "for this run" is worded to be true
   with and without the key.
2. **What carries.** Only a person's `--always`, approvals and refusals, for the key the broker already uses (operation,
   rule, exact target, second target) and only for the holds it already remembers (a file open or read, a held mutation, a TCP
   connect or UDP send). Never an alternate file (a descriptor), a refusal an unanswered ask left under
   `ask.on_timeout: refuse_always` (no person gave it), an approval under an `fs.ask_read` rule that opens a built-in
   credential entry to asking (asked once in every run), or any answer under the root-only approval floor. A run that
   cannot keep answers (root-only approvals; and, as a second line, an agent that runs as root or whose contract sets `setuid: true`,
   which a contract with `ask` and a root launcher already refuse) starts with none, says so in a gap line, and is not refused.
3. **From where: one line.** At its end a run with the key writes `run_end.standing`: what stood, built from the broker's
   own map and never from re-reading answer lines, with the facts it was written under. The next run reads that one line of
   the agent's newest earlier run and proves it by its digest against the head `chain.log` anchors for the run. The cost is a
   listing, one line of up to 2 MiB and one pass over `chain.log`, whatever the size of the earlier ledger.
4. **Which run is newest is proved, from `chain.log`'s lines and the runs' own closing lines, never from a clock or a run
   id.** A run id carries the wall clock at its start, and a clock that stepped back mints a later run an earlier id. A line's
   place in `chain.log` is the order the lines were appended, and that is not always the order the runs ended in: a sweep
   (`tego gc`, the next start) appends the line of a run whose launcher died inside its close after the lines of runs that ended
   later, and a run of the agent that keeps no answers can end while another lives. So the last line is only a candidate. Each
   summary names, as `after_run` with `after_head` (or `after_first`), the agent's last line in `chain.log` as its own start
   found it; the candidate is taken only when the agent's line just before it, read from `chain.log`, is that run with that
   head. A line that appears twice for an own run (or for a run whose directory cannot be read) at or after the line of the run the candidate names, a run of the agent between the two, a run the candidate names that is not
   there, or a summary that names none stops the carry. Every run with a line after the candidate must have a directory that can
   be read and whose first line names another agent; a missing, unreadable or undecodable one stops the carry, and so does a
   run of this agent that has no line in `chain.log` (running, or lost with its launcher: the next start's sweep ends and anchors
   it as a run that kept no answers), and a later directory whose record holds no first line (a power loss can leave one; a
   run that keeps answers makes its first line durable, and a forget line durable before the answer is removed). The agent
   lock makes the candidate the run that started last among the runs that keep answers. Any doubt carries nothing and the run
   asks; a run that began beside a sibling loses one restart's answers.
5. **The facts a summary is held to**, all compared, none optional: the agent's identity (ADR 0165), the contract hash and the
   effective hash (so any change to what the contract or the machine baseline says drops every answer; a comment or spacing
   does not count), the tego build, the tier, the invoking user, the host, a digest of the command given after `--` with its
   `run_command_grant`, the folder and the key version. A mismatch carries nothing and the line says which fact changed.
6. **Time.** Each answer stands until the moment its request was first held plus `ask.remember`, judged on the launcher's
   clock also in the middle of a run. An answer given in a run stands for that run whatever the key says.
7. **The record, no new kind and no new revision.** `run_start.ask_remember`, `answer.standing_run` (the run the person
   answered in), `run_end.standing` (with `after_run` and `after_head`, or `after_first`: the run it started after, decision 4; at most 256 entries and 1 MiB of JSON, never moved to a blob; past the bound the newest
   answers are kept and the rest counted `too_large`; an approval is left out while any block a person placed is in the run's
   set, in force, waiting for its time or over, since blocks are dropped at a restart) and a gap block `standing` on three
   whys, `standing-carried`, `standing-not-carried` and `standing-forgotten`, which are decisions about answers, not lost
   actions (they are live changes to the receipt and `tego status`).
8. **Seeing and taking back.** `tego ask standing [run]` lists a live run's standing answers with where each was given and
   until when; `tego ask forget [run] <ask_id>` or `forget <run> --all` takes them back; the dashboard's Approvals page lists
   them for a live run that keeps answers, with Forget and Forget all. A forget is written to the record first and only then
   removed, and is refused until the run's record has begun. There is no offline forget and no state file: to start with none,
   change what the contract says (`tego ask standing --agent NAME` prints how).
9. **One lock.** `ask.remember` takes the agent's lock a window takes, once per run: a contract with both keys holds one
   lock, and a second run of the agent while one lives is refused.

## Options considered

- A state file in `~/.tego`: a second place for the same facts, with no chain, writable by the same parties as the ledger,
  and a new way to fail.
- Reading every earlier ledger's answer lines: whole reads, and an older run could bring back an answer a newer one took
  back. Reading one proven line avoids both.
- On by default: it changes what every earlier "for this run" answer meant.
- Carrying across contract edits where the edit does not touch the answer: a second judge of what an edit means, which is
  where a widening would hide.
- Choosing the newest run by the time in its id: see decision 4.

## Stated limits

- An answer is for a path, an address or a name, not for an object: across restarts, as within one run, an allowed path
  allows whatever file is at that path then, and an allowed address whoever answers at it. A connect answer can stand for
  30 days; an address may belong to someone else by then.
- A run that did not end cleanly passes on no answers; the next run asks.
- Carried answers are as safe as the contract file and Tego's own records: a program that can write them (a record-only run,
  a program outside Tego's hold) can change what a later run carries, as it can change the contract.
- A wall clock set back keeps answers longer and one set forward ends them sooner; the agent that could set it (root,
  `setuid: true`) keeps no answers, and today cannot be started beside `ask` at all.
- The same agent on two machines that share a home never carries; a root-owned live run of another agent in the same ledger
  root, a run directory whose mode is taken, or a record deleted by hand stops the carry until the directory can be read again
  or `tego gc` has removed it.
- Answers do not move between machines or between agents. `tego watch` and `tego adopt` keep none.
- The record repeats each answer's exact target in every run's `run_end` for as long as it carries, after the run it came from
  was removed.

## Proof

Unit tests in `internal/runtime/askcarry` (the reader and its stop rules, each shown failing with the rule removed), `ask`
(the direction rule as a property test), `runtime` (restart, edit, block, forget, bounds, one lock) and `record`; an integration
test at tier landlock on the host with the real binary (`askremember_integration_test.go`); guest rows at tiers cgroup and
bpflsm on Ubuntu 25.10 passed. Still open: a Debian non-root row, an ordinary-user guest
row and a boot with the default LSM list (the bpflsm tier is skipped there), a row on a kernel with an older Landlock ABI, and a
person on a real agent.
