# ADR 0033: no_new_privs at every tier by default; a root-tier contract may opt into setuid, never into loading kernel code or touching BPF

Status: accepted; implemented 2026-09-24: the stage sets no_new_privs after the privileged drop unless the contract's setuid: true; compile refuses setuid at tier landlock and warns elsewhere; the root-tier arm answers the six calls EPERM at tiers 2 and 3. Condition as built: no dedicated `setuid` capability row yet; the opt-in is recorded by the run's contract copy and contract_hash and warned at compile, and the row lands with the next capability-matrix change. Proposed 2026-09-23. Amends runtime-launch R4 and R4a, ARCHITECTURE §5, GAPS A7, agent-contract (a new top-level field), enforce-landlock's filter table and spec/backend/CAPABILITIES.md.

Decision: (1) The child stage sets no_new_privs at every tier. Under the privileged ordering (R4) Landlock and seccomp are still installed before the credential drop; no_new_privs is then set by prctl after the drop and PDEATHSIG, before the ack. (2) A contract at tier cgroup or bpflsm may opt out with top-level setuid: true: the stage then skips no_new_privs as R4 does today, compile warns, and the capability line's new row setuid is true. Tier landlock refuses the field (no_new_privs is mandatory there). GAPS A7's workaround (sudo inside a root-tier run) keeps working under the opt-in, and E70 (P2) stays the answer that needs no opt-in. (3) At tiers 2 and 3, whatever the opt-in, the filter answers bpf, init_module, finit_module, delete_module, kexec_load and kexec_file_load with SECCOMP_RET_ERRNO(EPERM), refusals Docker's default profile also makes. They are confinement, not policy verdicts, like the io_uring and openat2 ENOSYS arms: no ledger line, stated in CAPABILITIES. (4) Stated residual under setuid: true: a root agent keeps every root power that neither Landlock nor this filter mediates (setns, perf_event_open, ioperm/iopl and the like); the capability line says so, and SEMANTICS does not call such a run confinement against root.

Why: [documented, runtime-launch R4 and R4a] R4 skips no_new_privs whenever spec.Privileged, which every root tier sets, and R4a states the filter allows init_module, bpf, mount and setns, none of which Landlock mediates.
[documented] BPF_OBJ_GET checks inode permission, not file_open, so Landlock does not see a pinned-object open; a root agent can open tego_run_set and delete its row, which silences the plane (ADR 0024), the recorder and the cgroup programs for its run.
[documented, security/commoncap.c cap_bprm_creds_from_file] Under no_new_privs an exec gains no ids or capabilities, so setuid binaries and file capabilities do not elevate; tier 1 already runs this way (GAPS A7).
[inference] R4 skipped the flag as redundant for Landlock and seccomp, not to enable setuid; its only user-visible effect is that setuid binaries elevate, which is the hazard, so the safe default is the flag and the feature is an opt-in.

Security argument: Fail-closed by default: without the opt-in, no process in a run becomes root through an exec at any tier. With the opt-in, the filter still denies the syscalls that would let root inside the run disable Tego's kernel state or replace kernel code; they are errno returns in the filter itself, so they hold with a dead supervisor. The opt-in is on every run's capability line, never silent.

Options considered: Rejected:
- The filter refusals alone, with setuid elevation left on by default (the security review's minimum): closes the hole in Tego's own state but keeps every other root power one setuid exec away, by default.
- Refusing setuid binaries with exec rules: a path list cannot name every setuid file.
- Keeping R4 and stating the residual: a root agent can switch off its own run's enforcement.

Consequence: Agents that run sudo inside a root-tier run declare setuid: true until E70; compile's error names the field. Tiers 1, 2 and 3 agree on setuid binaries by default. Six more filter compares at tiers 2 and 3.

Implementation plan:

- internal/runtime/launch/child.go: step 4 at every tier (prctl after the drop), skipped only when spec.Setuid; ADR 0029's sys.RestrictSelf receives the caller's flags unchanged.
- pkg/spec/agent: top-level setuid: bool (compile error at tier landlock, warning otherwise); pkg/spec/backend and CAPABILITIES.md: row setuid, one golden pair.
- enforce/landlock filter.go: rootTierDenyArm over the six syscall numbers per arch, installed when the handle is built for tier cgroup or bpflsm.
- Tests: filter unit tests per arch (x86_64, aarch64 tables). As root in GUEST and on MATRIX at tier cgroup, with a setuid-root copy of a tiny helper (chmod u+s in the guest): without setuid: true it runs with the user's euid; with setuid: true it gets euid 0, and bpf(BPF_OBJ_GET) on /sys/fs/bpf/tego/<hash>/maps/tego_run_set, init_module, finit_module and kexec_file_load answer EPERM while the run's refused connect stays refused. internal/runtime sudo_integration_test.go and privileged_test.go move to the opt-in.
Docs: ADR 0033; runtime-launch R4, R4a; ARCHITECTURE §5 step 4; GAPS A7; agent-contract; CAPABILITIES; README threat model (root inside a run).

## Amendment 2026-12-22: tier landlock's filter answers bpf(2) EPERM too

**Before.** Decision (3) installed the arm at tiers 2 and 3 only. At tier landlock the filter let bpf(2) through and
the kernel's own checks answered: `kernel.unprivileged_bpf_disabled`, which every supported distribution sets to 2.
The coverage table of 2026-12-21 showed the row as held by no layer of Tego at that tier.

**Now.** A run at tier landlock has its filter answer bpf(2) with EPERM, every command: the errno and the form of the
root-tier arm (an errno in the filter itself, no ledger line, it holds with no supervisor). An observe run's filter
has no such arm, as it has none of the refusing arms.

**Why.** The sysctl refuses an unprivileged task two commands, the creation of a map and the load of a program
(`map_create`'s and `bpf_prog_load`'s checks; before 6.5 every command). The others go on to their own check: a
lookup, update or delete on a map needs a usable map descriptor and nothing else, and BPF_OBJ_GET of a pin needs
inode permission, which Landlock does not see (the reason for (3)). A process of a tier-1 run that inherited a map
descriptor, was passed one, or runs under the uid that owns a pin could so read and change the map, and each such call
holds off the tracing programs of its CPU (ADR 0148 decision 6 names bpf(2) map calls as the way an unprivileged
process makes a watched program skip). On a machine whose administrator set the sysctl to 0 the run could also create
maps and load the program types the kernel leaves to unprivileged tasks (read from the kernel's checks, not run).

**What a run loses.** On a distribution kernel a program with no capability could already create no map and load no
program, so the commands left to it act on a map or a pin someone with the capability handed it, and nothing of Tego's
hands an agent one. The programs that use bpf(2) for their own work (bpftrace, a container runtime's device filter)
need root, which a tier-1 run never has. Docker's default profile refuses the call for the same reason. Not surveyed:
which calls the tools of each supported agent make; the claim rests on the kernel's checks above, not on a trace.

**Only bpf(2).** The other five calls of the root-tier arm (`init_module`, `finit_module`, `delete_module`,
`kexec_load`, `kexec_file_load`) need CAP_SYS_MODULE or CAP_SYS_BOOT. No process of a tier-1 run can hold a
capability: the launch drops to empty sets and no_new_privs is mandatory at tier landlock (decision (2)), so the
kernel refuses them already and the arm names the one call it admits without a capability.

**What a user must change.** Nothing in a contract; no field controls the arm. A program that calls bpf(2) inside a
tier-1 run now gets EPERM from every command. Until now it got EPERM from map creation and program loading on a
distribution kernel, and could use a descriptor it was handed. A run that needs bpf(2) is a root-tier question, and
tiers 2 and 3 refuse it as before.

**As built.** `internal/runtime/enforce/landlock`: `filterOpts.bpfDeny`, set by Prepare for every run whose tier is
not cgroup or bpflsm, and `bpfDenyTest`, which reads the number from the root-tier list. Tests:
`TestFilterBPFArmAtTierLandlock` (both architectures: bpf EPERM, the five others left to the kernel),
`TestPrepareRefusesBPFAtEveryTier`, and against the real kernel `TestFilterRefusesBPFOnKernel` (BPF_OBJ_GET of a
missing pin: the kernel's ENOENT without the arm, EPERM with it). The conformance cell `control/bpf-map-create` asks
every column; a runner without root asks it only where the sysctl is 0, since it cannot lower it
(`withoutUnprovableBPF`). A guest run as root on 6.17, whose control lowered the sysctl and created the map outside
the run first, held the cell on every axis, tier landlock among them: EPERM, no line. CAPABILITIES, SEMANTICS §1 and
GAPS C86 say the same.
