# ADR 0156: edit contract drafts without changing write authority

Status: accepted for the dashboard builder, 2026-11-12.

A person needs to review a watched run's draft in sentences, while a Full view must retain every field. A view
switch must not regenerate a file from the fields a smaller form happens to know about.

The browser carries the explicit draft through server forms. Simple removes only a grant the draft already spells.
Unknown fields and comments remain in the YAML node tree; a view switch with no change preserves the exact bytes.
The Full editor edits the same draft. Names for recorded addresses are explicit host answers, retaining transport
and port; they never come from an inferred DNS association. The real compiler remains the only contract validator.
A blank draft explicitly starts with empty write, exec, destination and environment grants and retains built-in
secret refusals. No new live widening is enabled by default.

New files use PlanNew/CreateNew. Registry saves and guarded project-file creates share registry.WriteFileAt,
the descriptor-relative contract publisher. Guarded replacements use that same publisher.
Changes use Current, PlanRaw/ApplyRaw or PlanChange/ApplyChange. Browsers still name existing contracts only by
opaque references in the ledger's bounded set. No browser path extends that set. SHA-256 stale-file checks, the
preview-bound acknowledgement, compile-before-write, origin, CSRF and governed-peer checks remain mandatory.

The widening list compares immutable compiled tables family by family through `pkg/spec/agentdiff`, a pure
Layer 0 specification package beside the compiler output types. It links no evaluator or decision engine.
`TestControlLinksNoEngine` remains unchanged and applies in both build configurations. Each family's result is
unchanged, narrowed, widened with its new entries, or cannot classify. A widening may also remove entries.
Every authority-bearing compiler field has exactly one row; reflection tests reject a missing row or a new
field in a custom classifier. The comparison orders each family's grants independently. Another family can
still refuse an operation a widened family grants, so this is not a proof of final decisions or equivalence.
Changed families it cannot order say "Also review: <family> changed and Tego cannot tell whether it allows more"
and require explicit confirmation, as widened families do. Every free edit still needs its acknowledgement.
Compiled profile output, resolved paths and full CIDR ranges are compared, without action probes or I/O.
The matrix is the seed of ADR 0153's general-contract composition check. Extend its rows to prove that
customisation is within the general contract family by family; unclassified results cannot prove that relation.

A security regression test found that the configured registry root could be a symlink even though agents/ was
partly confined with os.Root, which still followed an inward agents link such as `agents -> .`. Reviewed dashboard registry saves now
create and open every directory component, including agents itself, with O_NOFOLLOW beneath the preceding
descriptor. The final descriptor remains pinned through publication. The preview
also refuses a linked root in words; the descriptor walk closes the check-to-write race. This adds a refusal for
linked registry directories; it does not loosen a rule. Existing linked registries must be configured by real path.

A second regression swaps a loaded contract's directory for a link immediately before Replace. Dashboard writes
now ask the existing rulefile writer to open the supplied real path without resolving links again. The final
component walk with O_NOFOLLOW rejects the swap; later operations remain relative to that descriptor.
Linked contract directories are read-only from the dashboard until configured by real path. CLI defaults stay
unchanged. An invalid old contract can still be repaired: the real compiler must accept the replacement, the
review explicitly says that it restores the ability to start a run and requires review of every rule, and the
confirmation binds the old bytes and new compiled table. Old compiler errors are not echoed with hidden values.

The viewer's Simple/Full preference is a one-year scoped HttpOnly SameSite cookie. Native forms and disclosures provide the
same editing/check/save path without scripts. Source errors identify the run selector or preset group;
a missing or invalid run never offers a broken detail link. A rejected new-contract builder save retains the posted redacted editor text instead of
redirecting away its edits. Live errors update their field descriptions, and native error focus follows the
shell's scroll restoration. Save does not trigger the warning for abandoning an edited draft. With scripts the preview alone updates after a Simple choice.
The Full field guide defines every contract key, including nested MCP tools and model routes; a reflection test
checks coverage against the contract types. Simple compiler errors link to their source field or the Full control.
Environment values in existing files keep their existing hidden-value restoration; new raw drafts cannot carry
new environment values through the builder.

Proof is in the builder service, HTTP and chrome-tagged tests. The chrome-tagged checks require explicit invocation.
No runtime or kernel enforcement mechanism changes in this package.

## Fix round 1: one durable contract publisher

Registry entries, dashboard project creates and dashboard replacements now use the registry leaf package's
WriteFileAt. The owning rulefile layer retains its trust checks, locks, backups and journal. No record schema
changes. The registry leaf depends only on specification packages and platform syscalls; it never imports the
rulefile or dashboard layers.

Publication steps are: open every directory component with O_DIRECTORY and O_NOFOLLOW beneath its parent;
compare the final descriptor's device and inode with the reviewed identity when supplied; create a random
exclusive temporary file beneath that descriptor; write all bytes; set the requested mode; sync and close the
file; repeat the owning guards; recheck the temporary inode and SHA-256; for replacement, recheck the old file's
device, inode and SHA-256; atomically
publish without replacement for a new file, or rename over the verified old file for a change; sync the directory.
No contract under its final name is visible with partial contents. An ordinary failure removes the temporary
name and names its failing step. A directory-sync failure after publication says that the complete file was
published. Abrupt process termination before publication can leave an unreferenced temporary dot-file.
Registry post-publication resolution can still refuse an unusable entry. Its cleanup removes the file and
syncs the directory. A failed cleanup explicitly reports that the complete file may remain or that the
removal could not be synced. Existing caller error handling preserves those statements.
The inode/digest checks and final path publication syscalls are separate operations. Another authorized
writer to that directory can race them. This is not an atomic compare-and-swap against hostile directory
mutation; the no-partial-content guarantee describes this writer's publication of its complete temporary file.

Save's registry directories are 0700 and its contracts are 0600. Project creates are 0644; replacements preserve
the previous mode. The effective user owns new inodes, with the filesystem's inherited group. Replacement is
restricted by rulefile to that file's existing owner. Linked registry roots and linked agents directories are
refused even when a link points inward. Replacing the old file with another inode holding identical bytes is
stale. A linked or concurrently replaced backup is also refused. These new refusals fail closed.

Existing callers affected are tego rules learn --save, dashboard registry saves, rulefile Create and rulefile Replace
(including the dashboard and command-line rule edits). The name-resolution, trust, compile, write-entry and
journal guards remain their callers' responsibility. Tests cover `agents -> .`, interrupted publication, syscall
step ordering, directory identity substitution and same-byte inode substitution; caller regression results are
recorded in the fix-round report. Crash durability on a real filesystem remains owed in a guest.


## Fix round 1: exhaustive compiled-family comparison

The table below assigns every `RuleTable` and merged `Contract` field, including private metadata,
with merged-contract fields prefixed `Contract.`. The coverage guard does not exempt private fields.
A classified row may still return cannot classify for incomparable changes. Widened rows name every added
family grant or increased bound. Changes to the other rows always require review.

| Family | Fields | Ordering |
| --- | --- | --- |
| filesystem | `FS`, `Contract.FS` | write grants classified, including the empty-write root sentinel; other differing FS entries or AppArmor assertion cannot classify |
| filesystem approvals | `FSAsk` | classified |
| filesystem protection | `AskDenyWrite`, `DenyWrite`, `DenyWriteLinked`, `NameDeny`, `NameExempt`, `NameLeftOut`, `Reads`, `OwnState`, `OwnReadable`, `DenyReadPatterns`, `AbsentDenyRead`, `AskReadRelaxes` | cannot classify when changed |
| programs | `Exec`, `Contract.Exec` | image, directory, basename, unrestricted and anonymous scope classified |
| program arguments | `ExecCommands` | cannot classify when changed (amended 2026-12-20, "The command rules are ordered" below: with `CoreFiles`, ordered where every exec's decision moves one way) |
| destinations | `Net`, `Contract.Net` | destination scope and TCP/UDP containment classified; changed expiry deadlines cannot classify |
| destination approvals | `NetAsk` | destination scope classified; changed expiry deadlines cannot classify |
| environment | `Env`, `Deny` | classified |
| environment assignments | `Set` | cannot classify when changed |
| run limits | `Limits` | wall classified; other differing limits cannot classify |
| network limits | `NetLimits` | classified |
| approval configuration | `AskConfig` | broker presence, timeout, pending and standing refusal classified; hold changes cannot classify |
| credentials | `Contract.Credentials` | classified |
| read recording | `ReasonReads` | on/off classified; changed auto/off choice cannot classify |
| listeners | `Listen` | cannot classify when changed |
| ingress | `Ingress` | cannot classify when changed |
| DNS | `DNS`, `DNSQueries`, `DeniedResolved` | cannot classify when changed |
| proxy | `Proxy` | cannot classify when changed |
| HTTP | `HTTP` | cannot classify when changed |
| gate | `Gate`, `Workdir` | cannot classify when changed |
| live controls | `Live`, `Contract.Live` | cannot classify when changed |
| assurance | `NetAssurance`, `FSAssurance`, `ExecAssurance` | cannot classify when changed |
| recording | `Record` | cannot classify when changed |
| protection tier | `Tier`, `Reach` | cannot classify when changed |
| capture | `Capture` | cannot classify when changed |
| harness | `Harness`, `HarnessHook` | cannot classify when changed |
| launch grants | `RunCommandGrant` | cannot classify when changed |
| built-in refusals | `Builtins` | cannot classify when changed |
| compile context | `Home`, `ContractPath`, `PATH`, `agentUID`, `adopted` | cannot classify when changed |
| business rules | `businessRules` | cannot classify when changed |
| machine baseline | `EffectiveContract`, `Baseline`, `replayed`, `baselineReplayFacts`, `Contract.materialized`, `Contract.baselineCounts` | frozen baseline/replay context; a source-duplicate effective contract uses the existing families, independent effective authority cannot classify when changed |
| MCP | `Contract.MCP` | cannot classify when changed |
| models | `Contract.Models` | cannot classify when changed |
| process privileges | `Contract.IOUring`, `Contract.Keyring`, `Contract.IPC`, `Contract.Setuid`, `Contract.HostSockets`, `Contract.KeepDescendants` | classified |
| launch command | `Contract.Command` | cannot classify when changed |
| reserved declarations | `Contract.Prompt`, `Contract.Skills`, `Contract.Visibility`, `Contract.Docker`, `Contract.Containers` | cannot classify when changed |
| compiler metadata | `Hash`, `EffectiveHash`, `Profiles`, `Contract.Learn`, `Contract.Version`, `Contract.Name`, `Contract.Revision`, `Contract.Extends`, `Contract.Env`, `Contract.Limits`, `Contract.Record`, `Contract.Tier`, `Contract.Capture`, `Contract.Harness`, `Contract.Reason`, `Contract.Gate`, `Contract.Ask`, `Contract.file`, `Contract.origins`, `Contract.loaded`, `Contract.profiles` | non-authority metadata or declarations duplicated by compiled fields |

## Fix round 1: bind review and contain draft compilation

All new-contract and existing builder saves use `reviewAck` and `reviewOK`. The value binds SHA-256 of the exact
restored draft bytes; retained setup actions and displayed setup metadata; destination kind and canonical path;
final directory device/inode; the digest of each
profile and preset read; each loaded or absent machine-config layer and its digest; machine settings; and the
compiled result's digest. A failed offline lookup leaves `NetRule.ResolvedAt` zero because it supplies no
DNS evidence; successful resolution still stamps its clock. The binding retains every field, including TTL
and expiry (amended 2026-12-18, "What a review is bound to" below: every field, less the rows made of the invoking
user's session folders). With `max_stale`, missing evidence keeps the compiler's already-expired sentinel. The deterministic
snapshot includes opaque DNS/HTTP/proxy/gate data and the
command index's private data. Immutable built-in grammar callbacks use stable slots rather than process addresses;
unknown grammar objects or callbacks refuse the check. Existing edits additionally bind their base SHA-256. A narrowing carries the
same value in a hidden field. Wider and unclassified changes require explicit confirmation. Save revalidates the held proposal and
refuses any binding mismatch. The new preview says that inherited rules or destination changed. Directory identity is
also checked against the descriptor the shared publisher uses. Its pre-publication callback reloads source
bytes; it does not claim to freeze every filesystem object the compiler inspected. A dependency that changes
after the final source read is a later on-disk edit and will be compiled again when a run starts.

Amended in fix round 2: registry-directory preparation (0700) requires the same governed-peer, Origin and
CSRF guards as Save. The source Preview form uses POST and prepares the destination before the final
compilation. Creating its parents changes protected-path metadata, which must be bound in its prepared state.
Read previews do not prepare destinations; when the
registry directory is missing they withhold Save and ask for Preview. The builder read invariant is stated in
DASHBOARD.md's security section. The route snapshot regression enumerates the production registration table,
including followed aliases, for both read methods, using one real service and compiler for Rules and Setup.
Every preview case must reach a valid reviewed plan before comparing home, project and ledger snapshots. Project setup directories are made only after the reviewed acknowledgement matches.
Setup's exact planned directories may compile before their parents exist. This exception skips only that
missing-parent error; the remaining contradiction, protected-state and resolved-path checks still run. Runtime
compiles never use the preview option. Setup creates the retained paths without following a link before the
contract is published. The complete compiled snapshot is recomputed once within Save; the registry hook then
checks path and bytes against it, avoiding a duplicate full compile within the same deadline.

Generated environment assignments, setup metadata and the server-derived withheld list stay in an in-memory draft with a random opaque token,
authenticated session, canonical project/destination and agent name. Source and reviewed proposals share at most 64 serialized entries, 8 MiB per entry and 32 MiB total,
with eviction preferring the inserting session's oldest entry, otherwise the global oldest; insertion order breaks clock ties. Entries expire 30 minutes after creation and are purged on store access. The review binding also covers the retained setup folders, so a different authenticated draft with
identical final YAML cannot substitute other folder creation. Learned drafts retain the registry own-write guard
on Check and Save. Restoration clones the withheld list from the retained draft, never from the form, so an
unchanged rendered Save keeps its review binding. Check and view switches restore only server-held assignment values through the existing strict
placeholder restorer. Save uses the held reviewed bytes, including those values. A literal replacement, another session or a different draft destination is refused without
echoing values. Both YAML projections are redacted. Compiler diagnostics scrub the exact merged assignment snapshot, including
expanded project paths, PATH components and quoted forms. An inherited-load failure uses a generic diagnostic
when no trustworthy merged snapshot exists. A parser failure in the submitted document preserves only its
validated numeric line location, never its message or source values. Empty posted Full text is refused rather than recomposing its
source. New environment values still require a terminal.

Draft checks run in cancellable compiler-only children through the reviewed process-start wrapper. A shared
limit of two children and a 100 ms admission wait bounds concurrency for a governed program's request (it is then refused as busy); a person's own check (a request not marked governed, `draftcompile.WithGoverned`) waits for a slot until its start-up allowance or its request ends, so a burst of governed requests costs the person a wait and never the check (2026-11-26, public issue 92); a request shares a total 3 second compilation/admission budget across helper calls.
File publication and sync do not consume compilation time; they retain request cancellation.
The immutable built-in command grammar initializes once; a canceled waiter stops waiting immediately while
that single initializer finishes for later requests. Cancellation or deadline kills a running child and releases the caller. A slot remains occupied until the child is
reaped, including a child stalled in kernel filesystem I/O. Once both are occupied, other requests get
"busy, try again". The resolver is the existing no-lookup resolver: hostname validation is offline. Existing
lookup warnings run separately with their own bounded budget. Untrusted draft filesystem reads are confined to
the compiler child: inherited profiles/config layers, path/link and mount metadata, executable lookup/loaders,
secret-path expansion and protected-state checks. Project-path canonicalisation and preset composition also use
this pool: setup probes write-path metadata and project markers in a child, retaining its public creation metadata.
There is no profile-load fallback in the HTTP worker after failure. Destination guards and the publisher still
perform their necessary filesystem operations when preparing or writing the selected destination; the child
deadline is not a guarantee that every Save syscall is cancellable. A busy preflight retains the posted redacted
text and its authenticated draft handle for retry. The child starts no agent and writes no contract. No decision
engine is linked.

Evidence is in the retained service, HTTP, child-admission/cancellation and publisher regressions. Real governed
peer exclusion and crash durability remain owed in a guest. These are new stale-review and symlink refusals;
no refusal is relaxed and no record or receipt schema changes.

## Fix round 3: retain the proposal at review

The structured edit builder inserts a dated comment. Rebuilding at Save changed the proposal across midnight
and refused an unchanged acknowledgement. All builder saves now use the retention rule in
DASHBOARD.md, “Simple and Full contract drafts”. Preview stores the bytes, full review binding and setup or edit
metadata in authenticated memory. The acknowledgement carries the unique review identity and authenticates this retained proposal within its session. New-contract bindings also include the
composition draft identity. Raw and structured edits have distinct kinds; raw bindings also cover the
editor-input digest, and structured bindings cover the ordered edits. Every save-eligible Preview has its own random identity, including equal bytes from identical input. A later Preview cannot replace or refresh an earlier review.
Save performs the existing source, directory and exact-byte compilation checks, then publishes the held bytes.
Missing retained state refuses with one sentence asking for review again; no source, preset, run or edit builder
is used as a fallback. This adds an explicit refusal on expired or evicted reviewed state. No record schema changes.

`TestBuilderStructuredPreviewSaveAcrossMidnight` renders a dated structured review for both hostname lists and
saves its exact bytes after an injected midnight. `TestBuilderSaveNeverBuildsProposalAgain` counts proposal
construction across all six source/edit paths. Lost-draft, cloning and count/byte/expiry tests cover the memory
boundary. The real-compiler read-route table measures host fixtures only; real governed-peer exclusion and
crash durability on a real filesystem remain owed in a guest.


## Fix round 4: one review, one identity

Amended 2026-11-13 (fix round 5): the authenticated handler marks a governed or uncertain peer's Preview as read-only; it skips source and review retention entirely and the page offers no Save; a supplied retained-composition handle is refused before store access, so governed readers must preview fresh source.
Every save-eligible Preview mints a separate 192-bit identity from the system random source. Its acknowledgement
carries that identity and binds it with the reviewed bytes and compiled binding. Equal Previews never
replace each other. Reviews expire exactly 30 minutes after their own creation; reads, Save validation
and later Previews never extend that lifetime. Save atomically consumes the review after validation and
before publication, so a replay refuses; a publication failure also requires a new review. The retained
review is keyed only by its identity and checked against its authenticated session. Identity and
acknowledgement comparisons use constant time.
At capacity, insertion evicts the inserting session's oldest entry first, otherwise the global oldest,
using insertion order to break clock ties. Eviction only loses a review; an old acknowledgement can never
select a replacement.
The form carries the review identity as the 48-hex-character prefix of its acknowledgement, followed by a dot
and the MAC. The MAC binds that prefix with every existing reviewed-write field; no acknowledgement lookup
or content-derived key is retained. A random identity collision refuses instead of replacing stored state.
The shared source/review store retains the existing 64-entry, 8 MiB-entry and 32 MiB-total bounds.
No record or receipt schema changes. These are additional replay and lost-review refusals.


## Fix round 4: accept the current reviewed base

A Check after an external edit reviews the current source B, even if its editor opened at A. Its Stale flag
is a historical display warning, not a refusal of the newly reviewed B. Save first validates the submitted
base and current guarded source against retained B, then the directory and exact-byte compiled binding.
Only after those checks does it clear the historical flag, without rebuilding the proposal. An external
edit to C after Check still refuses and requires review again; publication retains its own base/identity checks.
`TestBuilderReviewAfterConcurrentEdit` measures both journeys for raw and structured forms. This corrects an
unintended refusal of a valid review; no source, directory, dependency or compilation guard is removed.


## Fix round 4: required source errors after preflight refusal

The renderer marks an empty required finished-run choice in both views even when an earlier project
preflight refuses. It retains the original refusal and offers no Save; it does not bypass preflight.
`TestBuilderMissingRunErrorWithCancelledPreflight` exercises an already-cancelled real request;
`TestBuilderMissingRunErrorsDoNotDependOnPreflight` covers refusal mapping and deduplication.
This deterministic defect does not identify the unrecorded preflight outcome behind the earlier intermittent
missing-run assertion, nor the separate generated-environment failure. Those historical causes remain unknown.


## Fix round 4: preserve native textarea blank lines

HTML consumes the first line feed immediately after a textarea opening tag. New-contract Full, Simple and
Save forms and raw Simple now share an escaped template helper that emits a protective line feed only when
their text starts with one. That preserves intentional blank lines without adding a byte to the submitted value.
The content remains template-escaped.
`TestBuilderNewLeadingNewlinesSurviveRenderedForms` parses HTML for Full-to-Simple-to-Full and Save, with
zero, one and two leading line feeds, then checks the exact published bytes. Regex form extraction alone
did not cover this browser parsing rule. `TestBuilderRawLeadingNewlinesSurviveRenderedForms` adds the raw
Full-to-Simple-to-Full-to-Simple Save journey and exact-byte check. Raw Full already has a protective formatting LF.
Review and record schemas are unchanged.

Amended 2026-11-13 (fix round 6): the live-region cache previously bypassed the handler's peer decision,
allowing a governed or uncertain reader to receive a person's new-contract preview credentials. Both builder
preview routes now render fresh through that path under ADR 0123's shared-cache rule. Ordinary-GET tests in
fix round 5 did not cover this path. Region regressions cover both request orders and uncertain readers;
ordinary person pages still reuse cached renders. Real peer classification remains owed in a guest.

## Integration with the bounded filesystem service (2026-11-17)

Rule operations retain the current own-image helper boundary and explicit caller context. The serving
process transfers its bounded review store exclusively over that trusted pipe and restores only a complete
reply. An abandoned exchange discards pending reviews, including an uncertain Save; review again before
another write. Governed and uncertain read-only previews never access or transfer that store. A helper
cannot multiply the compiler limit: two abstract socket reservations, scoped to this service, uid and network
namespace, are inherited by compiler children until actual exit. They carry no data and create no disk entry.
Machine snapshots preserve baseline source facts and UNKNOWN state; profile trust uses the selected caller.
Cancellation is checked after blocking reads and before new directory/file publications, including the
no-replace hard-link fallback. A submitted mutation can still have an uncertain outcome.

The newer standalone registry compatibility decision in `b68fbcab6` retains symlinked *ancestors* of the
configured registry. Its registry root and agents directory are still opened without following a link.
Reviewed dashboard saves retain the strict no-link walk for every component and bind the final directory
identity. The broader no-link rule for standalone ancestors remains open pending a compatibility
decision; this integration does not delete the existing parent-link regression.

The family matrix explicitly treats withheld Learn history as compiler metadata and compiled private
business rules as unclassified authority. A change to that authority requires review, and no evaluator is linked.

## The rule editor says the compiled comparison's direction (2026-11-21)

The Change rules form (`PlanChange`) and `tego rules edit` named a change's direction, narrows, widens or mixed, from
a lexical model of the file (`internal/check/rule`, direction.go): its own entries, resolved, with no profile, glob
or link in it. The compiled-family comparison above only added review items on top, so the word a person read could
still be the model's: a pure refusal read "mixed" and asked for a confirmation because a family it could not order
changed, `/usr/bin/cat` beside `cat` read as a widening though both compile to one grant, and a glob read "May read
./*.pem, May read ./*.pem".

The direction is now the comparison's alone. `PlanChange` compiles both texts and `agentdiff.Fold` gives one word:
narrows when every family is unchanged or narrowed, widens when some family widened and none narrowed or could not be
ordered, mixed otherwise. A family that cannot be ordered is mixed and never narrowing; a comparison that cannot be
computed is no proposal (the plan's `Err`). Each sentence takes the direction of the families its list is about, and
a sentence whose families compiled to the same tables says "No change: the compiled contract allows the same", which
is how an entry a profile the contract extends also grants reads. The edit core's file reading still words the
sentences where the compiled rows cannot say a side and still decides the live "Also apply now" blocks' list changes; it
gives an edit no direction at all (amended 2026-12-18): a test compiler, which returns no table (`Service.Compile`,
`Service.Check`; only tests set those), leaves nothing to compare, and the edit is confirmed like a widening.

The refusal side of the filesystem families is now ordered (`pkg/spec/agentdiff/fsrefusals.go`), which is what made the
words above available: a `deny_read` row (a refusal, or a question when `AskRead` marks an `fs.ask_read` entry) added or
made stricter narrows, one removed or made looser widens (and is named), a question that goes beneath a folder that is
now refused loses nothing, and the `deny_write`, approval-scope protection, `deny_read` pattern and nested-read rows of
the protection family are ordered the same way, each only a refusal. A refusal beside a grant at the same path, a
question under a stricter refusal, a changed attribute of a row that stayed and every other protection field
(`DenyWriteLinked`, the name rules, own state, `AbsentDenyRead`, `AskReadRelaxes`, held-read mode, name rules and aliases)
still say cannot classify. The ordering reads the compiler's rows and evaluates nothing. It is held to the decision
engine by `TestAgentdiffNeverCallsLooserTighter` (`internal/policy/decide`) and `TestPlannedNarrowsNeverLoosensWhatTheEngineAllows`
(`internal/control/rules`): over random contracts and random edits, a pair the comparison folds to narrows is
probed with `decide.Evaluate` at tiers landlock, cgroup and bpflsm over reads, writes, programs and destinations, and none
may be answered more permissively afterwards. A mutation that calls a removal narrowing fails it.

A "never allow" a person is offered from a line (`ActOn`) is checked with the compiler before it is shown, as every
other choice that adds a refusal of a name already was for a built-in socket: a `deny_read` or `deny_write` entry for a
name that is not there yet is refused by the compiler (`path-missing`), so the choice says that, in words, and the folder
that holds the name stays offered, instead of an effect nobody could have. A "never allow" for a held write at a level
wider than its `fs.ask` scope is refused when an `fs.write` entry beneath still allows its own subtree, since the effect it
words ("refuse writes to everything under") would not be true of the next run. The asks beneath a refused folder that go
with it are said in the sentences, one each, and the compiled comparison shows nothing becomes allowed.

A diagnostic that lies in a profile the contract extends names the profile, its file and the line in it. The draft
compiler's generic withheld message for a failed inheritance (its words may quote a value) is followed by one location
line per fault, "profile <name> · <file> · line N" or "the draft · line N", from the loader's structured positions and never
its message.

"Apply now" and "Also apply now" place a live block begun-first, as an Undo's lift and a Redo's placement do: the begun line
is written to the journal before the block is placed, then the outcome. A change whose own journal line failed places
nothing, and begun lines that cannot be written place nothing. A change that cannot be applied live says what the next run
is (in force the next time the agent starts) and gives the line that starts it again.

The 503 page "The contract check could not finish" names which case happened, by the refusal's type: the machine is busy,
the check was still working, the checker could not start, the request was cancelled, earlier checks are stuck on a location
and hold every checker slot, or the location does not answer. Its status code and refusal class are unchanged. No record or
receipt schema changes.

Review fixes (2026-11-21, after an adversarial review). A sentence takes the direction of every family its list can change (an
`exec.allow` entry with words also changes the program arguments' family) and is never narrowing, and never "No change", while
any family of the change cannot be ordered, so it agrees with the overall direction. "No change" says it holds only while the
profile that also grants it stays as it is. A pattern entry's sentence says what the compiled contract gives: the files the
pattern matches when the agent starts, and that a file created later is not covered (the compiler expands a pattern over the files
there; spec/policy/SEMANTICS.md §2). "Act on this" (`ActOn`) gives the picked change the compiled comparison's direction and lists
what it newly allows; a change that cannot be compared is not proposed; its menu of choices alone keeps the action's word. The
wider-level "never allow" over an `fs.ask` scope words its effect as not covering a write entry beneath it in a profile, which
the edit core cannot see. The restart line is the run's recorded command, hidden when it holds a credential-looking value, as every
other printed command line is. The property tests tell a question from a refusal (the engine's ask rule names) and reach removed
`deny_write` rows, removed patterns, removed nested reads and profiles; the mutations that survived the first versions now fail them
or the directed `agentdiff` tests.

Accepted 2026-12-17 with conditions (ADR 0100, amendment of the same date): the preview's per-entry compiled fact (`entryfact.Facts`: the place of each entry before and after, and what the table decides there) takes its allow and refuse verdicts from the decision core (`decide`) at the table's own tier, and only when that is the tier the next run will have, in the draft-compile helper, by the exception of [ADR 0100](0100-second-binary-and-handoff.md) (1a)'s amendment of the same day; "asks" and the places are read from the rows and held by unit tests, not by a second copy of the core. No sentence a person sees changes yet.

## What a review is bound to (2026-12-18)

Amends "Fix round 1: bind review and contain draft compilation". A Save is bound to what the person reviewed and to
the rules the contract inherits. It is no longer bound to what happens to lie in the invoking user's session folders
at that moment.

**Bound, as before.** The contract's own text (the exact bytes, and for an edit the base they were read at); every
profile and preset read; every machine config layer, loaded or absent, with the machine settings and so the baseline;
the destination; and the compiled tables before and after, every field of them, which is where the rows that follow
from those sources and from the project's files are (a `.env` that appears in the project makes a refusal row, and
that row is bound).

**Left out.** The rows the compile's inventory of the session folders makes. The inventory starts at
`/run/user/<uid>`, `$XDG_RUNTIME_DIR` and the tmux and screen folders (`BuiltinRefusals.Runtime` and `IPCDirs`) and
follows a linked folder to where it leads, so a row of it can lie outside them; what is left out is said by what the
filter tests, not by a place. It is defined in one place, by what it leaves out and by the field it leaves it out of
(`reviewLeftOut` and `RuleTable.ReviewView`, `pkg/spec/agent/review_view.go`), and the compiled binding is taken of
that view of each table (`compiledBindingWithGrammar`):

| field | left out of it |
|---|---|
| `FS` | the built-in read refusals whose rule is `builtin.host_ipc`, which only that inventory makes: each pipe it found, and each folder it refused whole (one it could not list, one past the inventory's bounds, or one with an entry that vanished or a dangling link) |
| `Reads.Nested` | an entry of the same rule, built in: such a row again, where a write entry of the contract lies over it |
| `Builtins.PeerSockets` | an entry whose path is an ssh agent's socket by its name beneath a `Runtime` folder, when it is one of a gpg-agent of another `GNUPGHOME` (`gnupg/d.*/S.gpg-agent.ssh`) or the second entry of a named one (the first, by its name, is in every table) |
| `Builtins.PeerNames` | a pin whose path is an ssh agent's socket by its name beneath a `Runtime` folder: it is in the table while the socket's folder exists |

Every other field, and every other row of these four, stays bound. A container's socket the contract names keeps its
entries and its pin in the binding, in a session folder as well: they follow from an entry of the contract.

**Why.** None of these is a rule. The rules they come from are fixed and say the same whatever is found: a pipe in a
session folder is refused, and an ssh agent's socket there is the contract's to decide. What the table holds beside
that is those rules applied to the folder's content at one moment, which any process of the user changes at any
moment (a gpg-agent started for a throwaway `GNUPGHOME`, a shell's pipe, the first use of a keyring in the session),
and no profile, layer, baseline or file of the project decides it. No run takes it from a review either: a run
compiles its own table when it starts and takes the inventory then. Bound, it refused a Save with "the rules this
contract inherits changed; review again" when nothing a person could review had changed, and a second review could be
refused the same way.

**A folder's link count leaves the table.** `FSRule.Nlink` is a regular file's link count, the fact a covered file's
row may be compacted on (ADR 0043 D6 (d)), and 0 for anything else. A folder's count is its number of subfolders, so a
folder made inside a write entry moved the entry's row and with it the binding: a run that wrote where its contract
lets it write refused the next Save. The count was read by nothing for a folder (the plane's compaction reads it for a
regular file only).

**What a person sees.** A Preview followed by a Save goes through when only the session folders changed in between,
and when a run made a folder where the contract lets it write. The Save is still refused, with the same sentence, when
a profile, a preset, a machine layer or the baseline changed, or a file appeared in the project that makes a new
refusal row; and as stale when someone else changed the contract's own text. A write entry added directly beneath
another write entry, with nothing between, reads "No change". Nothing a run enforces changes: the table a run takes is
the whole table, session inventory included.

**Not claimed.** The view does not make the two compiles of one Preview see one session: an entry that comes or goes
between the compile of the old text and the compile of the new one can still show as a difference of that Preview's
comparison. A Save keeps the direction its Preview showed: its own compile is compared for the binding, not for the
direction, because the rows the view leaves out only refuse and every run takes them again at its start, so one that
appears between the two changes nothing a run may do. The mount, device and filesystem facts of a row stay bound, so a
mount that changes between Preview and Save still asks for another review.

Tests: `TestReviewViewLeavesOutTheSessionInventoryAndNothingElse`, `TestReviewLeftOutNamesFieldsOfTheTable` and
`TestAFolderRowHoldsNoLinkCount` (`pkg/spec/agent`); `TestBindingHoldsEveryFieldOfTheTable`, which changes each field
of the table by reflection and fails for a field the binding does not hold, and
`TestBindingLeavesOutTheSessionInventory` (`internal/control/draftcompile`);
`TestASaveIsBoundToWhatWasReviewedNotToTheSessionFolder` (`internal/control/rules`, the real compiler).

## The command rules are ordered (2026-12-20)

Amends the family table of "Fix round 1: exhaustive compiled-family comparison". The program arguments family
(`ExecCommands`, and `CoreFiles` since ADR 0174 D18) is classified: `pkg/spec/agentdiff/commands.go` orders a change by
the decision `ExecCommands.Index.Decide` makes of every exec (allow, then ask, then refusal, from loose to strict), and
only under sufficient conditions read from the two tables, because that decision is not monotone in the entries (ADR
0048 (1), (2)): a bare entry lifts a tool's words, a file several ruled names resolve to is read as all of them and the
strictest decides, and an ask match decides before an unlisted refusal. The order is the rules' decision of a complete
argv within the matcher's bounds: a refusal made only because a dispatch passes the bounds (command-unresolved) or an
argv is too long to read (args-unreadable) is not compared, so the next run can admit such an exec after a change
called Narrowed or Unchanged. Within that scope, one table is at least as strict as another when
the loaders and the Rust core tools are the same (and git's candidate set, where both rule git); the core tools files
held to names are the same files of the same kind, each whole in both tables or in neither, and each held to no more
programs (amended 2026-12-22 with ADR 0174 D23, `coresAtMost`: the name rule of such a file sits after every deny and
ask step and before the allow side, and what the allow side reads of an admitted start does not depend on the names
granted; until then the core files had to be the same); each
tool's deny entries hold the other's, its ask entries are the same, and a tool the other constrains it constrains to no
more allow entries; each ruled file is read as every tool the other reads it as, leaving out a reading as a tool no
entry rules (a bare allow entry alone, whose row starts no program of its own), which meets no entry and reaches no
other tool (amended 2026-12-22, `carryAs`: where a contract's only command rule is a core tools file's name rule,
compile reads every bare entry's file as its tool); and where it reads a file as one more
tool, or a tool gains its first deny entry, that tool starts no program of its own and neither table holds an ask entry
or a runtime grant's exact pattern. Strict both ways is Unchanged, one way Narrowed or Widened, neither CannotClassify.
A table with no command rule decides nothing, so any table is at least as strict as it; the supervisor asks the rules
only of a table that has some (`HasRules`), which every condition above carries from the stricter table to the other.

What a person sees: adding `kubectl set resources` beside `kubectl get` widens and still asks the acknowledgement,
removing it narrows, and the Undo of the addition narrows (the dashboard's Undo and `tego rules undo` ask nothing for
it); a sentence about an `exec.deny` or `exec.ask` entry takes the direction of the programs and program arguments
families (`keyFamilies`). Where the core tools are one program file held to the names a contract grants (GNU's on
NixOS, the Rust ones on Ubuntu 25.10 and later), adding `cat` beside `ls` widens, with the sentence "Start cat from
<file>, the core tools as one program file", and removing it narrows; adding a program of its own beside such a file
(`git` to `[sh, cat, ls]`) widens, and its Undo narrows (amended 2026-12-22). Not ordered, so Mixed: any
`exec.ask` change, a change of the Rust core tools file the rules read, a core tools file that turns from whole to held
to names or back, or that only one of the two tables holds (so the first core tool a contract grants of such a file,
and taking its last one away), a tool that starts others newly read from a file or given
its first deny or ask entry, such growth beside an ask entry, and a change that both
adds and takes away. No record, receipt or contract schema changes.

Tests: `TestCommandOrderingAgreesWithTheDecision` (`pkg/spec/agent`: at least 20000 pairs of contracts compiled by the
real compiler from a vocabulary of worded, bare, deny and ask entries over kubectl, a second name of its file, git, rm and
npm, each pair the comparison orders checked over its execs by both tables' decision; it fails against an ordering by
the number of allow entries, on a second name of a file among others), `TestCoreToolOrderingAgreesWithTheDecision`
(added 2026-12-22: every contract over eight or nine entries that name one core tools file or a program of its own, in
three layouts of such a file, every ordered pair of them, 392,192 pairs, each pair the comparison orders checked over 37
starts by both tables' decision; it fails against a comparison that ignores whether a file is whole, or that reads the
names the wrong way round), `TestAProgramAddedBesideACoreFileIsWidened` (the same layouts: a program added beside the
name rule leaves this family Unchanged; it fails when every reading of a file is carried),
`TestCommandChangesAreOrdered` (the cases one by
one), `TestCommandRulesAreOrderedByWhatTheyDecide` and `TestAnInterpreterReadByIdentityOnlyIsNotLetGo`
(`pkg/spec/agentdiff`), `TestACommandEntryIsOrderedByTheCompiledComparison` (`internal/control/web`) and
`TestRulesUndoOfACommandEntryFollowsItsDirection` (`internal/control/cli`).

## The restart line repeats the start options (amendment 2026-12-24)

Old: the line that starts the next run was `tego run <rules file> -- <command>`. Options the run was started with,
such as `--tier` or `--record`, were not in it, and a copied line could start the agent with other or weaker settings.

New: `tego run` records the options it was given in `run_start` (`start_options`, spec/record/v1), and the line holds
them. `--status-file` is not recorded: it names a new folder that a second start cannot use. No option of `tego run`
takes a secret, and the record accepts only long options with a value of a few lower-case letters. For a ledger
without the field the line is as before, and the panel still asks the person to add the options. No contract changes.

## Saved rules are replaced as a change (amendment 2026-12-24)

Old: `tego rules import` and `tego setup` wrote new rules over saved rules of the same name with a plain file write. The
old text was gone, `tego rules history` did not list the replacement, `tego rules undo` could not take it back, and the
question `Overwrite it?` did not say what would change.

New: both compile the old and the new rules and list, before the question, what the new ones allow more, what they allow
less and which families cannot be ordered. The write goes through `rulefile.Replace`: one journal entry with the
compiled direction, the old text in the journal and beside the file as `<file>.bak`. `--force` skips the question and
nothing else; without a terminal the list is printed and nothing is replaced. The text that is written is the text that
was compared, over the text it was compared with: when either changed meanwhile, nothing is written. Where no history
can be kept (no ledger root yet, or a file the history's guards refuse) the old text is kept as `<file>.bak` and the
output says that undo does not know of it. Rules that cannot be read are not replaced, because their text could not be
kept.

Why: a replaced rules file changes what every later run may do, as an edit does, and an edit already says so and can be
undone. No contract changes.

`tego setup` compares in the agent's project. `tego rules import` does not know that folder, so an empty one stands in
for it, one that no path of either file holds, and the list writes a path in it as the rules have it (`./out`, `../x`). An
entry that names something this machine does not have is not in the compiled rules; when only one of the two files has
it, the list names it as not compared and the direction is mixed. A refused write (`fs.deny_write`) is in the compiled
rules only where it lies in a place they let the agent write in or ask to. One that has no place there, and that only one
file has, is named as not compared too, and the direction is mixed, in two cases: a write entry is left out because its
parent folder is missing (also where both files have that entry), or the agent's folder is not known. In the stand-in folder an
entry named from the agent's folder (`./keep`) and a place written in full (`/home/me/project/`) never meet, though they
do where the agent runs. `tego rules edit` follows the same rules, the second for a saved agent that is linked to no
project: an edit that adds a program not installed here was journaled as narrower; it is mixed now, and the output names
the entry.

Limit: `tego rules history` and `tego rules undo` know only a rules file that a run here has run (or one the dashboard
created), as after an edit. Rules replaced before their first run come back from `<file>.bak`; after a run of the file,
undo gives them back. Proof: `TestUndoOfReplacedRules`, `TestRulesImportNamesTheAgentsOwnFolder`.

## `tego rule` takes the compiled direction and asks (amendment 2026-12-24)

Old: `tego rule` took a change's direction from the action and the run's line: `--block` narrows, `--allow` widens, and
`--ask` narrows when the line was allowed. The rules may have changed since that run. `--ask` on a connection allowed
under `net: {mode: open}`, after a person had closed the network, adds a destination, and the change was called
"narrows", journaled so, and written from inside a run. A widening was written without a question.

New: `tego rule` compiles the rules there now and the changed text in one context and takes the direction from the
comparison, through the function the dashboard uses (`rule.CompiledDirection`). It prints the direction and what decided
it, with `--dry-run` too. A change that is not narrowing lists what the next run may newly do and which families cannot
be ordered, and is written only after a yes at a terminal or with `--yes`; inside a run it is refused, with `--yes` too.
Rules that do not compile now give nothing to compare: the change is mixed. The journal's word is the dashboard's
(`rule.JournaledDirection`).

What a user must change: a script that runs `tego rule` for a change that is not narrowing adds `--yes`; without a
terminal and without it the command writes nothing and exits 2. This holds for some `--block` changes too: the first
`fs:` entry of a contract without that section also grants the section's device files (`/dev/null` and others), which
the comparison calls a widening, as the dashboard already did. No contract changes.

The dashboard's menu still words each choice by its action before one is picked; the picked change has the compiled
direction. Proof: `TestParityCLIAndDashboard`, `TestRuleWiderIsConfirmed`, `TestRuleWritesNothingInsideARun`.

## An edit of a list that two keys share is refused (amendment 2026-12-24)

Old: a rules file may write one list for two keys with a YAML anchor and alias (`deny_read: &s [...]`,
`deny_write: *s`). `tego rule` and the dashboard's forms changed the one list, so an entry removed from `fs.deny_read`
was also removed from `fs.deny_write`, and the page named only the first.

New: such an edit is refused, also for a shared section and for the removal of a shared entry. The message names both
keys with their lines and says to write the list out in both places. An aliased list is read as the loader reads it, so
the page shows its entries. Another list of the file, another entry of the list and an anchor that nothing takes are
edited as before.

Why refuse, and not write the list out: the person who wrote the file said that the two lists are one. Only that person
knows whether both should change, and a file rewritten without being asked hides the question. What a user must change:
write the list under each key, or edit the file with `tego rules edit`. Proof: `TestAnEditOfASharedListIsRefused`,
`TestAnEditBesideASharedListIsMade`, `TestARuleOnASharedListIsRefused` (`internal/check/rule`).

## Tools, web requests and names are ordered, and a change names what it takes away (amendment 2026-12-24)

Amends the family table of "Fix round 1: exhaustive compiled-family comparison" and "The command rules are ordered".

Old: every change of an MCP server's `tools`, of `net.http` or of `net.dns` said "cannot classify", also one that only
refused a tool more. Two changes of ordered families said a wrong or no direction. The last program that left an
`exec.allow` list was said to widen the program arguments, because a table without command rules counts as looser. A
`fs.deny_read` or `fs.deny_write` entry written at a place that a built-in refusal holds could not be ordered. And a
narrowed family said only that the next run may do less.

New, each read from the function that decides at run time:

- **Tools** (`tools.go`, `mcptool.Decide`): between two tables that declare the same servers, alike in everything but the
  names in their tool lists, every name either table writes and one that neither writes are asked of both; allowed is
  looser than asked, and asked than refused. A server that only one table has brings a program or a destination, and one
  that gets or loses its `tools` section goes behind the relay or comes out of it: those stay unordered, as does every
  other changed field.
- **Web requests** (`requests.go`, `httppolicy.Match`): a method at a path prefix is within a table that takes that
  method, or every method, for the same host and port at the same prefix or above it. Two longer prefixes never hold the
  shorter one, and named methods never hold every method. A host without an entry is refused every request. Without
  `net.http` every request to a declared model host is sent, so the first entry narrows and the loss of the last widens.
- **Names** (`lookups.go`, `dnspolicy.Match`): between two brokers alike in everything else, `net.dns.allow` and
  `net.dns.types` are ordered: a name within the same name or a `*.` entry above it, a `*.` entry within the same or a
  higher one, and no list holds every name. Another mode, cache, stale time, number of queries at once or refused
  address stays unordered.
- **The last program** (`commands.go`): a table whose `exec.allow` list starts none of a tool's files allows no argument
  of it, so it is at least as strict about that tool. An entry with words that leaves as the last one stays unordered:
  the contract's own command may start under any name.
- **A refusal at a built-in place** (`fsrefusals.go`): a declared entry that repeats what a built-in refusal does there
  changes nothing, and one that adds a refusal narrows. Two equal refusals of one place are one, also where a profile
  holds the second: removing the own one changes nothing, and the page says that another entry still refuses.
  `deny_read: []`, which switches the built-in list off, still widens. Under a live fence (`live_fence`) such an entry
  stays unordered.
- **Words**: a result carries what the change takes away (`Result.NoLongerAllowed`: what its undo would newly allow). The
  dashboard's sentence of a family names up to three things each way and counts the rest. `tego rules edit` names what a
  saved edit takes away, as it names what it allows.

Why these and not the other families: each of the three deciders reads only whether a list holds a name, a prefix or a
suffix, so the order can be proved against it over a small universe with one member that no list names.

What a person sees: the undo of a change that only added a tool, a request path or a name asks nothing now, because it
takes something away. Every other place that skips a question for a narrowing change edits lists these families are not
in. No contract, record or receipt changes.

Tests (`pkg/spec/agentdiff`): `TestToolListsNeverCallALooserTableNarrower`, `TestRequestListsNeverCallALooserTableNarrower`
and `TestLookupListsNeverCallALooserTableNarrower` hold 200,000 random pairs each to the run-time decider, with a fuzz
target beside each; `TestToolListsAreOrderedByWhatTheRelayDecides`, `TestRequestListsAreOrderedByWhatTheForwarderSends`
and `TestLookupListsAreOrderedByWhatTheBrokerAnswers` are the rules one by one, both ways; and
`TestCompareWorkGrowsWithTheRows` counts their work. `TestTheLastProgramThatLeavesNarrows`,
`TestProgramListsAgreeWithTheDecision` (`pkg/spec/agent`), `TestADeclaredRefusalAtABuiltInPlaceIsOrdered`,
`TestBuiltInRefusalsAgreeWithTheDecision` (`internal/policy/decide`), `TestAnUndoOfANewlyOrderedFamily`
(`internal/control/rules`) and `TestRulesEditSaysWhatASavedEditTakes` (`internal/cli`).

## A refusal that goes with its folder, and a server's own destination (amendment 2026-12-25)

Amends "Tools, web requests and names are ordered" for the families "filesystem protection" and "destinations".

Old: a refusal that only the old table had always counted as something the new one allows. Compile makes such rows for a
folder's own entry: Tego refuses writes of `.vscode`, `.bashrc` and other files inside a folder the agent may write or
ask about, and lists the read refusals inside a write entry. So taking the folder away was said to allow
`Write app/.vscode` and `Read app/.env`, which nothing allowed. And a `net.allow` entry that went while a tool server's
`url` names the same address was said to allow a new destination, because the rule derived from the url was compared with
the server's name in it.

New, each read from the function that decides at run time:

- **Approval scopes** (`openplaces.go`, `AskDenyWriteTarget`): a refusal inside an `fs.ask` folder only keeps a question
  from being asked. When it goes, the change allows more only if the new table still lets a write or a question reach the
  place: a write entry or an approval scope at, above or beneath the place, its resolved path, another name of it or a
  link on the way to it. An equal built-in refusal that stays beside a write entry refuses the same.
- **Write entries** (`DenyWriteTarget`): the refusal inside an `fs.write` folder also refuses a change of the file's mode,
  owner or attributes, and a run refuses such a change nowhere else, whether a write entry covers the file or not
  (`spec/policy/SEMANTICS.md` section 1). So the change still allows more. It now says what:
  `Change the mode, owner or attributes of app/.vscode (it was refused)`, and `Write` only where a write can come through.
- **Reads** (`HeldReads.Nested`): that list refuses nothing itself. A place that leaves it is a change only when its own
  `deny_read` row goes too. When the last place leaves it under `fs.reads: auto`, runs at Basic protection no longer hold
  their reads, and files made or linked during a run are no longer refused by their names: the change allows more, and
  says that. Under `fs.reads: direct` a refusal that comes to lie inside a write entry is not enforced at Basic
  protection: that was said to allow less, and now says that it allows more.
- **Destinations** (`NetRule.MCP`): the server's name in a derived rule decides nothing and is not compared. The derived
  rule is TCP alone, so an entry that goes takes UDP away, one that comes brings it, and the sentence names that half
  (`Connect to udp://api.example.com:443`).

What stays as it was: a git directory in a folder that goes or comes still says that Tego cannot tell, because the list
of git directories is not ordered.

What a person sees: taking away a folder the agent has to ask about, or an address that a tool server's url still admits,
allows less and is not asked about. Nobody has to change a contract. No record or receipt changes.

Tests: `TestAgentdiffAgreesWithTheDecisionAtEveryPlace` holds 200,000 random pairs of compiled contracts to the decider at
every place of a small project, reads, writes, moves, links, attribute changes and questions alike, with a fuzz target
beside it; `TestAFolderThatGoesTakesItsWriteRefusalsAlong`, `TestAFolderThatGoesKeepsItsReadRefusals` and
`TestADestinationThatAServersURLStillAdmits` (`internal/policy/decide`) are the cases above, both ways;
`TestAWriteRefusalThatGoesIsReadAgainstWhatStays`, `TestAReadRefusalLeavesItsWriteEntry` and
`TestAServersOwnRuleIsReadAsTheEntryItStandsFor` (`pkg/spec/agentdiff`) are the rules one by one;
`TestCompareWorkGrowsWithTheRows` counts their work; and `TestRulesEditTakesAFolderAway` (`internal/cli`) and
`TestThePreviewOfAFolderThatGoes` (`internal/control/rules`) read the sentences.

## A second agent has a name of its own (amendment 2026-12-25)

Old: `tego setup` named an agent after its project's folder, whatever agent it was. Setting up Codex in a project that
had Claude Code met Claude Code's rules and asked `Overwrite it?`. No, the default, kept them, and the guide went on as
if Codex had been set up: its last question, `Start Codex now?`, started Claude Code. Yes replaced the first agent. For
a second project whose folder has the same name, No went on in the first project's folder.

New: a name belongs to one agent, which is one program in one folder. Where the folder's name is another agent's, the new
agent's name also holds the folder above its project (`play-app`) or its program (`app-codex`), and after those a number.
The guide says which agent has the name and that it stays as it is, and asks nothing. The question stays where the same
program is set up again in the same folder, and for a rules file that names an agent itself. An agent whose rules cannot
be read, or whose folder is gone or not known, counts as the same one, so it is asked about.

Rejected: asking for a name (one more question for something Tego can answer); replacing with the old rules kept as
`.bak` (the person asked for a second agent, not for another first one).

Nobody has to change a contract; agents that are there keep their names. Tests: `TestASecondAgentInAProjectHasItsOwnName`,
`TestNameBeside` (`internal/cli`).
