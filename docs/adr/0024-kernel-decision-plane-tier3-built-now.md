# ADR 0024: build the BPF LSM tier now, as a kernel decision plane that tier 2 also runs without a boot change

Status: accepted 2026-09-29, as amended by T0's measurements. Built through T16 on 2026-10-04: steps A to E, the fill, mode probe, Tier 2/3 wiring, compile column and record fallback. Exec handover now delegates decisions and terminal outcomes when complete live kernel recording is available, with metadata notifications retained and supervisor fallback otherwise (enforce-plane §2.19). Dated matrix and performance evidence remains tied to its recorded binary/kernel. Proposed 2026-09-23. Amends ADR 0002 and ADR 0011; identity is ADR 0025. FEATURES E8 moves from P1 to P0 for this hook set; E54's remainder stays P1.
Amended in part by ADR 0048 (accepted 2026-10-06; P2 built 2026-10-19 and in verification, its acceptance not met): bprm_check gains the exec-pin steps, a `tp_btf/sched_process_exec` program and three maps join the plane, and its ptrace hooks refuse an argv-guarded target ((5), (11)).

Decision:
(1) One CO-RE object, bpf/decide.bpf.c. Each hook body is written once and exposed twice: SEC lsm/<hook> (BPF_LSM_MAC) and SEC fmod_ret/security_<hook> (BPF_MODIFY_RETURN). The ancestry walk is one global subprogram, walk(dentry, vfsmount, run_idx, gen), verified once per program: its pointer arguments reach it as scalars through a per-CPU slot, and its body is bpf_loop(64, step), whose callback climbs one level (d_parent, or mnt_mountpoint and mnt_parent at a mount root) and does that level's one row lookup, with the walk's state in a stack struct (T0's form d). It is bounded to 64 steps, with a mount crossing counting as one; a disconnected dentry or an exhausted bound refuses with path-unresolved. The walk returns an int; an lsm program maps it to 0 or -EACCES before returning (the LSM return range rejects the unmapped int), and fmod_ret programs do the same under (7). The plane needs bpf_loop in the kernel's BTF (5.17+, or a backport such as RHEL 9.8's); a kernel without it gets no plane mode from the probe.
(2) Modes. LSM mode where bpf is an active LSM; fmod_ret mode otherwise; the fanotify fallback where neither passes the probe. The machine setting bpf.plane (auto | lsm | fmod_ret, /etc only) pins a mode for operators and for ADR 0017; auto prefers LSM mode. fmod_ret mode is not offered on a kernel whose config shows Clang LTO (CONFIG_LTO_CLANG), where a security_ function can be inlined at a call site. The mode is part of the build's pin directory name, so two modes never share maps.
(3) Probe. doctor's mode probe loads the mode's full hook set. In a scratch cgroup it performs a scoped refusal through at least one syscall per hook, and outside the cgroup a matching action that must pass. A mode is selected only when every hook counted. The probe also checks BTF presence, bpf_loop and bpf_rdonly_cast in BTF (which pick the object build, (9)), and the 6.1 prototype (argument count) of every security_ and bpf_lsm_ function used. The result is cached per boot and build in the run-probe cache (runcache.go), together with D6's functional LSM check, and written to the build's pin directory, so a run that adopts a pinned build runs no probe.
(4) Tiers. bpflsm is the plane in LSM mode and needs bpf active. cgroup is the plane in the probe-selected mode, else the fallback. auto takes bpflsm where it can. Tiers 2 and 3 enforce one semantics: SEMANTICS §2's nearest-wins walk and §4's exec rule, intersected with the inherited tier-1 Landlock ruleset. SEMANTICS §4's 'allowed in tier 3 when its interpreter is allowed' is withdrawn, because tier 3 also installs Landlock, whose EXECUTE rule refuses an unlisted script. The capability line records decision_plane: lsm, fmod_ret or fanotify, and reports deny_read nested in a write entry as enforced at tier 2 only once step A is loaded.
(5) Hooks, in landing order.
- A:
  - file_open: read and write decisions only. Exec rows are never applied here, so PT_INTERP's open of ld.so needs no exec row, and a directly invoked loader is decided by bprm_check.
  - bprm_check_security: exec by inode and name, and anonymous images; exec is decided only here.
  - path_rename and path_link: SEMANTICS §2's REFER rule, refusing when the source's nearest entry is more restrictive than the destination's. This also stops a deny_read file being renamed or linked out of its tree.
  - path_unlink and path_rmdir.
  - R15c's ancestor rule in the kernel: renaming, unlinking or removing a deny_write target, or any directory between its write entry and the target, is refused, using ancestor rows.
- B:
  - path_mknod (in may_o_create, before an O_CREAT create makes the inode), path_mkdir, path_symlink, path_truncate, and file_truncate where the kernel has it.
  - path_chmod, path_chown, inode_setxattr, inode_removexattr, and inode_set_acl and inode_remove_acl (6.2+).
  - socket_create: ADR 0018's allowlist for every family; kern != 0 returns 0.
  - The dentry-only inode_ hooks walk d_parent within the superblock. Prepare keys a row on every mounted root at or below a deny target (from mountinfo), so that walk always meets it. A walk that reaches a superblock root with no row returns 0: these hooks exist only to protect deny targets, since Landlock governs no chmod, chown, xattr or ACL.
- C: mmap_file and file_mprotect, with ADR 0027's policy.
- D: unix_stream_connect and unix_may_send, where connect_unix is absent (below 6.7).
E54's remainder follows as P1: ptrace_access_check, ptrace_traceme, bpf, socket_bind, socket_sendmsg, and key_permission, whose security_ function exists (this corrects GAPS C32). Network stays on the per-run cgroup programs and the supervisor.
(6) Scoping. Programs are global: each does one run_set lookup on bpf_get_current_cgroup_id() and returns 0 on a miss (R2, I1). file_open does not decide files the kernel opens for a stacking filesystem (FMODE_BACKING, 6.6+), because the user's own open of the overlay file was already decided.
(7) A decision returns 0 or -EACCES and nothing else (SEMANTICS §5). The verifier leaves BPF_MODIFY_RETURN unbounded, so this is a unit-tested rule of decide.bpf.c. The fanotify EPERM exception and tier 3's designed EPERM for exec both end.
(8) fmod_ret runs at the entry of the security_ function, so each body reproduces what the wrapper does before the chain. Path hooks return 0 for an IS_PRIVATE inode, as security_path_* do. mmap_file computes the effective prot as mmap_prot() does: READ_IMPLIES_EXEC on a mount that is not noexec adds PROT_EXEC.
(9) Every hook argument is read with direct BTF loads. The walk's reads of kernel objects (d_parent, the mount crossing, the identity fields of ADR 0025 (4)) go through bpf_rdonly_cast where the kernel's BTF has that kfunc (6.2+, and backports such as RHEL 9.8's), else through CO-RE bpf_probe_read_kernel. These are two builds of decide.bpf.c, the rdonly build and the probe-read build, and the probe picks one from BTF: a program naming a kfunc the kernel lacks fails to load, weak or not. lockdown=confidentiality refuses bpf_probe_read_kernel at load on every kernel, 6.17 included, so under it only the rdonly build loads, and a kernel without bpf_rdonly_cast (AL2023 6.1) has no plane mode under confidentiality. The gate is the kfunc in BTF, not the kernel version.
(10) Arming. The run's run_set row is inserted after the child stage's first execve has returned and before the ack, the same arming point as ADR 0021's marks. The stage's exec of the tego binary therefore meets no row and needs no admission, and the agent cannot exist before the row.
(11) Record. A decision leaves its rule_idx in a task-storage map, which tracing programs can use (present in 5.14's bpf_trace.c). ADR 0016's fexit programs read it; they exist on file_open, path_mknod, path_mkdir, path_rmdir, path_unlink, path_rename, path_link, path_symlink, path_truncate and file_truncate. On every other hook (bprm_check, chmod, chown, the xattr and ACL hooks, mmap_file, file_mprotect, socket_create and the unix hooks) the plane emits its own refusal sample. It never emits one on a hook that has a recorder fexit. In fmod_ret mode each fexit shares the plane's trampoline; in LSM mode it is a second trampoline.
(12) Lifetime is ADR 0022's; slots and rows are ADR 0025's and 0026's.
(13) At tiers 2 and 3, once step C is loaded and probed, the seccomp arm that refuses every memfd_create where the kernel lacks MFD_NOEXEC_SEAL is dropped, because bprm_check and mmap_file refuse anonymous images race-free. The MFD_NOEXEC_SEAL arm stays as defense in depth; tier 1 is unchanged.
(14) Step E. With steps A and B loaded, ADR 0026 in place and ADR 0016's producer table live, the filter inherited at tiers 2 and 3 stops notifying write-opens and fs mutations, unless the contract has fs.ask entries (P1). The plane decides those actions race-free and the kernel records them.
(15) Stated residuals.
- In fmod_ret mode a refusal skips the other LSMs' hooks for that access, their audit included.
- Root outside the run can detach the plane, as it can every tier-2 program. Root inside the run is ADR 0033's.
- If a kernel drops the security_ exemption, fmod_ret mode fails at load and the probe falls to LSM mode or the fallback, never to silence.
- arm64 is unmeasured: until an arm64 row runs ADR 0017, the probe decides there and the fallback is expected.

Why: [measured, guests booted with each kernel's own lsm list] fmod_ret programs on security_file_open, security_bprm_check, security_mmap_file and security_path_unlink refused inside one cgroup and allowed outside it, 1000 of 1000, on 6.17, Ubuntu 24.04's 6.8 (no bpf in lsm), RHEL 9.8 5.14, AL2023 6.1 and 6.12, Debian 13 6.12 and Fedora 7.0. A real lsm/file_open program and a BPF_LSM_CGROUP deny attach on the Ubuntu kernels and never run (0 of 1000), as ADR 0002(b) states.
Cost per open:
- A trivial LSM program: +0.12 to +0.21 µs on 5.14-6.17.
- A trivial fmod_ret program: +110 to +277 ns.
- The in-run walk at depth 9: +180 to +510 ns.
- For comparison, a fanotify round trip is 13-19 µs for an allowed open and 47-59 µs for a refused one, paid by every process on a marked mount.
The 32-level walk with direct loads loaded under confidentiality on 6.17 and 5.14.
[measured] Per host call, with the full set plus the fexit recorder and the lookup missing:
- Open: +197 ns (fmod_ret) or +222 ns (LSM) on 6.17; +218 ns on 6.8; +236 or +308 ns on 6.1.
- mprotect: +76 to +118 ns.
- 5-op fs iteration: +1.2 to 1.5 µs.
- compileall: within ±2%.
- Every hook loads on RHEL 9's 5.14, file_truncate included; only AL2023 6.1 lacks file_truncate.
- Cold attach plus removal of 21-22 links: up to 1.81+1.81 s (6.8, RHEL 9 fmod_ret), 2.29+2.29 s (RHEL 9 LSM), 0.02+3.7 s (6.1 LSM).
[documented, master verifier.c, checked today] check_attach_modify_return admits any security_ function in both CONFIG_FUNCTION_ERROR_INJECTION branches; check_return_code leaves BPF_MODIFY_RETURN unbounded.
[documented, mainline] may_o_create calls security_path_mknod before the create; security_mmap_file hands the hook mmap_prot(file, prot); security_path_unlink returns 0 for IS_PRIVATE; fanotify_release allows pending events.
[documented, fs/open.c v6.6 and fs/backing-file.c v6.8, checked today] Overlay real files reach security_file_open in the agent's task; on 6.2+ setfacl goes through security_inode_set_acl and rewrites the mode without security_path_chmod.
[documented, kernel/trace/bpf_trace.c v5.14, checked today] Task storage is available to tracing programs, so no BPF LSM dependency.
[documented, LWN 813724] The security_ exemption was called a stopgap in 2020 and is still in mainline.
[inference] With file_open alone, rename or link out of a nested deny_read tree bypasses it, and without the ancestor rule 'mv .git .git.old; mkdir .git' yields unprotected hooks once item 14 stops the notifications.
[inference] Every fanotify hazard exists because the decision is made in a stoppable userspace process, or after the object exists; the plane removes both.

Security argument: Fail-closed by construction:
- The decision is made in the kernel on the object the kernel resolved (bprm->file, the path hook's dentry, the opened file), so there is no time-of-check gap. The supervisor's exec, deny_write and loader races (C30 a and b, C31, R15c) close.
- The plane only refuses. Returning 0 hands the call to the rest of the chain, so a plane bug that admits too much falls back to the inherited Landlock floor, and one that refuses too much fails closed.
- Its state outlives the launcher: pinned programs, rows held by the run's Landlock domain (ADR 0025), a build never removed while a row exists (ADR 0022), and links pinned (ADR 0020). A stopped or killed launcher changes nothing the plane decides.
- A mode that does not load, or in which any hook fails the scoped probe, is never used silently. The run gets another mode, or the fallback with its capability line, or a refused Prepare when the contract pins a tier that needs the plane.
- Protected names cannot be moved or replaced out from under their rules: REFER for deny_read, ancestor rows for deny_write.
- Host processes pay a lookup and are never decided. Kernel-internal opens for stacking filesystems are not re-decided on a path no rule names.

Options considered: Chosen: the plane in two attach modes, with fanotify as the probe-selected fallback.
Rejected:
- Keep fanotify and close only E39: E15, E16, E34, E35, E37 and E40 stay, every open on a marked mount pays 13-59 µs, and the exec, deny_write and loader races stay.
- Tier 3 only as designed (BPF_LSM_MAC gated on lsm=): absent on Ubuntu 24.04, 25.10 and 26.04, stock WSL2 and hosted CI, and a second decision path.
- fmod_ret mode only: concentrates the exemption's upstream risk where the documented interface exists.
- BPF_LSM_CGROUP: 10 hooks host-wide, needs bpf active, and cilium/ebpf v0.22 cannot load it.
- kprobe decisions: cannot override a return value.
- stage_pending admission in the kernel: a second arming point and admission code keyed on the launcher's binary identity; arming after the stage's exec needs neither.
- A tid-keyed hash for the scratch: an update and a delete per decision; task storage works for tracing programs.
- Probing file_open only: an inlined or bypassed security_ function would go undecided without notice.
- Step A without rename, link and unlink: nested deny_read is bypassable by rename or link.
- fexit on every plane hook for a uniform record: doubles LSM mode's trampolines for hooks Landlock never refuses, where the plane's own sample is exact.

Consequence: Wherever a plane mode loads, tier 2 closes E15, E16, E17, E24, E34, E35, E37, E39 and E40. The static non-PIE constraint, the fanotify quotas, the stage exemption and ErrStage* go, and refusals read EACCES in every tier. At tiers 2 and 3, C30 (a) and (b), C31's loader, R15c's deny_write (ancestors included) and the memfd floor below 6.3 close race-free, and GAPS B1 leaves the critical path. tier cgroup and tier bpflsm become equal in what they enforce; bpflsm is the documented interface to choose where the boot line allows.
While a build is attached, every host open, exec, mmap and path operation pays a lookup. The measured costs per mode are published in CAPABILITIES and doctor, and ADR 0022 bounds them in time. LSM mode and fmod_ret mode cost the same per open within 130 ns either way (P7's raw open loop on 6.17: fmod_ret minus lsm -105 to +128 ns; the earlier +25 to +72 ns for LSM is below that resolution, and a python probe's +2 us for fmod_ret did not reproduce), and LSM mode costs about 0.5 s more cold attach and removal on RHEL 9, because the recorder's fexit cannot share the bpf_lsm_* trampoline.

Implementation plan:

Prerequisites on master: ADR 0017 (the suite, both modes on bpf-active rows), 0020, 0022, 0023, 0026, 0016 steps 2-3, 0033, 0034.
Step A (L), one landing unit with ADR 0025 and ADR 0028 S4:
- bpf/decide.bpf.c: shared bodies, both SEC variants, the global bpf_loop walk and the 0/-EACCES discipline, generated per byte order and per reader (rdonly and probe-read, (9)) in internal/bpf/gen.go.
- enforce/cgroup plane.go: load one mode; adopt pinned objects (mode in the pin directory name); arm the row after the stage's exec (internal/runtime run.go: WaitNotifyFD, Arm, Ack); rows from the core.
- internal/doctor plane.go: the per-hook probe, the BTF, prototype and LTO checks, the runcache entries and the mode file.
- enforce/select.go, pkg/spec/backend matrix.go and spec/backend/CAPABILITIES.md: decision_plane and the deny_read-nested row, as one golden pair. Tier bpflsm becomes Buildable. spec/config/v0 gains bpf.plane. Prepare places no fanotify mark when a plane mode is selected.
- Tests:
  - Unit tests of the return discipline and the row compiler.
  - As root in GUEST (6.17 with bpf active: LSM mode by default, fmod_ret via bpf.plane) and on MATRIX (both modes on every bpf-active row): each hook refuses in the run and allows outside it and in another run.
  - REFER cells: rename and link of a deny_read file out of its tree are refused.
  - deny_write ancestor cells: mv .git .git.old is refused.
  - Exec cells: a direct loader is refused unless listed; PT_INTERP loads; memfd exec is refused.
  - SIGSTOP and SIGKILL of the launcher mid-run: an open under a deny_read beneath a write entry stays refused, and host opens are unaffected.
  - lockdown=confidentiality boots of 6.17 and 5.14.
  - An overlayfs mount under a write entry: writes work, with one line naming the user path.
  - Kill tests 1, 4 and 7 at tier cgroup on MATRIX; the overhead benchmark rows.
- Measure: the load and verify time of decide.bpf.c with the walk in every hook on 5.14 and 6.1; cold attach and removal at the final trampoline counts per mode on 6.8, RHEL 9 and 6.1; the idle memlock of a lingering build.
Step B (M): item 5B's hooks, the mounted-root rows, and socket_create with io_uring: true admission (ADR 0018 PR 3). Tests:
- A refused create leaves no file.
- The TOCTOU cells (a thread swapping a symlink during a deny_write decision) pass.
- setfacl -m u::rwx, chmod, chown and setxattr on a deny_write target are refused, including on a tmpfs mounted below a deny target.
- An io_uring AF_VSOCK socket is refused under io_uring: true.
Step C (M): ADR 0027, then item 13, with step C probed before the memfd arm is dropped.
Step D (S): the unix hooks, with conformance cells on 5.14 and 6.1.
Step E (S): item 14, measured on kill test 4's pip kind.
Docs:
- ARCHITECTURE §2, §10, §11 and §14: the mode per row, and the host-cost table per mode and kernel.
- SEMANTICS §2, §4 and §5; REASON-CHANNEL item 1.
- enforce-cgroup-observe: E15-E40 marked fallback-only.
- GAPS B1, B6, C30, C31 and C32.
- FEATURES E8 (P0 minimal), E9b (condition) and E54.
- CAPABILITIES and doctor: the cost table.

*T0 spike, 2026-09-29 (measured; the walk's form, TIER3-PLAN §3 "Verifier plan"):* prototypes in `bpf/spike/walk.bpf.c`
with the loader `tools/spike/walk` (a spike, built only with `-tags tegospike`, never embedded), run as root in the
KVM guest (2 vCPU, 2G) on 6.17.0-41-generic (lsm= plus bpf), RHEL 9.8's 5.14.0-687.49.1 and AL2023's 6.1.186 (each
kernel's own lsm list, both with bpf), each also booted lockdown=confidentiality; raw output in
`tools/spike/walk/results-2026-09-29.tsv`. Every form is the same walk: d_parent to a mount root, then
mnt_mountpoint/mnt_parent, 64 steps at most, a crossing one step, one lookup per step in the slot's inner rows map
(HASH_OF_MAPS by run_idx, inner keyed by `struct inode *`), a row of another gen counting as absent, identity
(i_ino, i_generation, s_dev) checked on a hit. Four programs per form: lsm/file_open, fmod_ret/security_file_open,
lsm/path_rename and fmod_ret/security_path_rename (these walk both ends: two calls). Forms: **a** global
subprogram over u64 addresses with a plain bounded `for`; **b** the same loop `__always_inline`; **c** one
`bpf_loop(64, step)` whose walk is inlined; **d** `bpf_loop` inside a global subprogram. Each with two readers:
**rd** `bpf_rdonly_cast` loads, **pr** CO-RE `bpf_probe_read_kernel`. The global forms take their pointers as
scalars laundered through a per-CPU array slot (root may store a pointer into a map value; a load back is a
scalar), so no caller needs a probe read.

Verified instructions (file_open / path_rename) and the kernel's verification time, lsm file_open, minimum of 5 loads:

| Form | 6.17 | RHEL 9 5.14 | AL2023 6.1 |
|---|---|---|---|
| a-rd | 217,385 / 217,409; 293 ms | 35,855 / 35,879; 24 ms | reject (no bpf_rdonly_cast) |
| a-pr | 16,338 / 16,362; 16 ms | 19,074 / 19,098; 8.7 ms | 18,899 / 18,923; 19 ms |
| b-rd | 249,747 / 573,502; 335 ms (rename 803 ms) | 36,544 / 81,586; 21 ms (59) | reject |
| b-pr | 65,901 / 126,925; 53 ms (107) | 57,022 / 113,811; 35 ms (110) | 57,280 / 114,307; 41 ms (88) |
| c-rd | 808 / 1,603; 6.0 ms | 741 / 1,469; 3.1 ms | reject |
| c-pr | 1,562 / 3,171; 7.6 ms | 2,404 / 4,857; 7.2 ms | 370 / 725; 0.6 ms |
| **d-rd** | **822 / 846; 4.6 ms** | **757 / 781; 4.6 ms** | reject |
| **d-pr** | **631 / 655; 5.1 ms** | **872 / 896; 5.6 ms** | **391 / 415; 0.6 ms** |

fmod_ret verifies the same instruction count faster (d forms 0.7-1.3 ms). The wall time of a load adds a fixed
35-66 ms that a 55-instruction fentry program pays too (attach-target resolution in the loader), so a whole
decide.bpf.c set costs that per program on a cold build, whatever the form; a pinned build pays none.
Per call, the kernel's own run time per invocation (bpf_stats), a 13-step walk with one mount crossing and no row
hit, in the governed cgroup / outside it (the run-set miss), lsm file_open, quiet 6.17: a-rd 418 / 85 ns, b-rd
622 / 103, c-rd 464 / 76, d-rd 461 / 74, a-pr 1,803 / 142, b-pr 1,487 / 118, c-pr 855 / 74, d-pr 763 / 76; fmod_ret
d-rd 461 / 73, d-pr 801 / 65; lsm path_rename (two walks) d-rd 804 / 67, c-rd 802 / 71. RHEL 9 and AL2023 spread
more between repeats (rd 295-1,288 ns, pr 449-2,776; misses 43-302 ns), and the wall-clock loop (a Go open+close
at 2.3-3.5 µs bare) moved by the same order between repeats, so only the order stands: rdonly loads cost about
half of probe reads per walk, and form does not matter beyond that. Wall, quiet 6.17, d-rd: +840 ns (lsm) and
+780 ns (fmod_ret) per open in the governed cgroup, +270 to +400 ns outside. Every program that loaded, on every
row: a deny row on a directory refused a governed open seven levels below it (EACCES), the same open outside the
cgroup passed, a row whose gen was not the run's was walked past, and the in-kernel clear removed it.
- An lsm program that returns the global walk's int unchanged is rejected (the LSM return range); fmod_ret accepts
  it. The caller maps the walk to 0 or -EACCES, which (7) requires anyway.
- **Lockdown=confidentiality refuses `bpf_probe_read_kernel` at load on all three kernels, 6.17 included** ("program
  of this type cannot use helper bpf_probe_read", 5.14 and 6.17; "unknown func" on 6.1). (9)'s "below 6.2" is wrong:
  under confidentiality only the rd forms load, on 6.17 and on RHEL 9.8, whose BTF carries the backported
  `bpf_rdonly_cast` and `bpf_loop`. AL2023 6.1 has no `bpf_rdonly_cast`, so under confidentiality it has no plane
  mode, as (9) concluded for below 6.2; the gate is the kfunc in BTF, not the version.
- A weak `bpf_rdonly_cast` the kernel lacks rejects the program ("invalid func unknown#..."), so the rd and pr readers
  are two builds of the object, selected by the probe from BTF.
- (2)'s LTO check: CONFIG_LTO_NONE=y on all three (6.17's /boot/config, the RHEL and AL2023 packages' config), and no
  `.llvm.` symbol in any row's kallsyms. security_file_open and security_path_rename are in each row's BTF, and
  fmod_ret loaded, attached and refused on all three; lsm programs ran on all three with bpf active.

**Recommended form: d.** The walk is one global subprogram, `walk(u64 dentry, u64 vfsmount, u32 run_idx, u32 gen)`,
fed through the per-CPU laundry slot, whose body is `bpf_loop(64, step)` with the walk state (inner map, dentry,
mount, mount root, gen, result) in a stack struct. Reads through `bpf_rdonly_cast` where the kernel's BTF has it
(6.17, RHEL 9.8; the only reader under confidentiality), CO-RE probe reads otherwise (AL2023 6.1). It verifies in
391-896 instructions per program, rename's two calls included, in at most 6 ms per lsm program, against 16k-573k
instructions and up to 0.8 s (b-rd rename, 6.17) for the plain loop; per walk it costs what the fastest loop form
costs with the same reader. Rejected: a and b with rdonly loads (0.3-0.8 s of verification per program on 6.17, a
cold decide.bpf.c set of 20 programs in the tens of seconds); b-pr (53-110 ms each, 2x the per-call cost); a-pr
(loads everywhere without lockdown, 16-19k instructions, 9-19 ms, but no reader under confidentiality and 2-4x
d-rd's per-call cost); c (the same as d, twice the instructions on rename and link). Condition: `bpf_loop` is 5.17+
(RHEL 9.8 backports it); a kernel without it in BTF gets no plane mode from the probe. (1)'s "global subprogram,
verified once per program" stands; T1 amends (1) and (9) with this form and the lockdown finding (done, see the
next note).

*Amended 2026-09-29 (T1, TIER3-PLAN §11; accepted):* T0's findings are folded into the decision text above, which
was wrong in two places. (1) now names the walk's form (d: one global subprogram whose body is `bpf_loop(64,
step)`), the lsm program's mapping of the walk's int to 0 or -EACCES, and the condition that the kernel's BTF has
`bpf_loop` (5.17+ or a backport). (9)'s "below 6.2" is replaced: lockdown=confidentiality refuses probe reads on
every measured kernel, 6.17 included, so the rdonly build is the only one that loads under it (6.17, RHEL 9.8), and
a kernel without `bpf_rdonly_cast` in BTF (AL2023 6.1) has no plane mode under confidentiality. (3)'s probe checks
both kfuncs and picks the object build; the step-A plan generates both builds. The Why's "32-level walk with direct
loads loaded under confidentiality on 6.17 and 5.14" measured a walk with no probe read; the walk that crosses mounts
needs a reader, and under confidentiality that is `bpf_rdonly_cast`. (2)'s LTO exclusion stands: no measured row
(6.17, RHEL 9.8, AL2023 6.1) has Clang LTO, and fmod_ret loaded, attached and refused on all three. The slot's row
maps are ADR 0025's as amended the same day (kept per slot, rows carry gen). tier cgroup with a plane mode and tier
bpflsm share one `compile --test` column (ADR 0019's 2026-09-29 note).

*Amended 2026-09-29 (T2):* the walk's scalar pointers travel through the
task's own storage (`tego_plane_scratch`), not the per-CPU slot T0 used: an LSM or fmod_ret program runs with
migration disabled but can be preempted, so a per-CPU slot could be overwritten by the next program on the same
CPU and the walk would read another task's dentry. Task storage is private to the task that is deciding.

*Note 2026-09-29 (tier 2):* the same holds for the refusal sample's path buffer, which T9 had made
per CPU: filled in a `bpf_loop` before the ring reserve, it could be overwritten by another task's refused exec on
the same CPU and carry that task's path on this run's line. It is task storage now, created for the sample and
deleted after it; `bpf/tests` `TestPlaneKeepsNoPerCPUScratch` refuses a per-CPU map in any map `decide.bpf.c` uses.

*Note 2026-09-29 (tier 2 under lockdown=confidentiality; built):* (9)'s two readers now apply to tier 2's record too.
bpf/trace_proc.bpf.c is compiled twice (internal/bpf/gen.go): `trace`, CO-RE probe reads as before, and `tracerd`
(`TEGO_TRACE_RDONLY=1`), which calls no `bpf_probe_read_kernel*`: fields by direct loads off the programs' BTF
arguments, kernel strings a byte at a time through `bpf_rdonly_cast` (to `struct new_utsname`, whose first member is a
char array) in a `bpf_loop`, the connect's `sockaddr_in`/`_in6` through `bpf_core_cast`. Both are one object
(`bpf.ObjectTraceProc`: the same programs, maps and pins under one `bpf_hash`); `bpf.Load` hands out the build
`bpf.ChooseReader` picks by the plane's rule, `tracerd` wherever the kernel's BTF has `bpf_rdonly_cast` and `bpf_loop`,
lockdown or not, so one build per kernel and the one every run there loads. cgroup_track now reads by direct loads
(tp_btf, 5.5+) and cgroup_net already read through `bpf_rdonly_cast`, so each keeps one build. A second finding:
`bpf_probe_read_user` is not refused by lockdown, but cilium/ebpf v0.22.0 rewrote it (and the kernel reads) to the
legacy `bpf_probe_read` whenever its feature test for `bpf_probe_read_kernel` failed, which lockdown makes it do;
`internal/bpf` fixes that test to present (proberead.go; every supported kernel has the helper), so argv at exec and
`uprobe_ssl`'s capture load as written. Measured as root in the KVM guest on 6.17.0-41, booted
lockdown=confidentiality: `tracerd`'s 13 programs load in 123 ms; doctor's D7 29 of 29 hooks and capture's 6 of 6;
the internal/bpf, observe, enforce/cgroup, capture/uprobe and doctor suites pass. The same suites pass booted with
the host's lockdown (integrity), where `tracerd` is also the build loaded; there observe's
TestIntegrationChainReturnIsTheVerdict and TestIntegrationHeldRecordsAreTheirOwnActions (the earlier held-record
fixes) pass under both builds, and under confidentiality under `tracerd` (with this change). **Condition:** under lockdown=confidentiality a kernel without `bpf_rdonly_cast`
or `bpf_loop` in BTF (AL2023 6.1) has no tier-2 build: Prepare refuses naming lockdown before creating anything, and
D7 fails tier cgroup's trace_proc rows with that cause, so tier selection falls to landlock (not measured on that row).

*Note 2026-09-29 (T12):* step A (`file_open`, `bprm_check_security`, `path_rename`, `path_link`, `path_unlink`, `path_rmdir`) is built in both modes and runs at tier cgroup (T2 to T6, T8, T9, T10); the `bpflsm` constructor (T7), steps B to E (T13 to T16) and the kernel matrix suites (T11) are not. enforce-plane carries the per-rule state.

*Note 2026-09-29 (walk review, built):* (1)'s "a mount crossing counting as one" is replaced: a mount crossing
costs the walk no step. The crossing cost an extra step because the callback moved to the mountpoint and the next
iteration looked the mountpoint up before climbing, so a row 64 components above a file with one mount between them
was refused by the kernel and allowed by decide.PlaneRows.Find and compile --test (enforce-plane R25). The callback
now skips the lookup at a mountpoint it has just crossed to (the mountpoint names the path the mount root below it
did) and counts levels climbed, not iterations: the walk's step is Find's, path components only. bpf_loop runs
2 x (64 + 1) iterations (TEGO_PLANE_WALK_ITERS), a lookup and a crossing at each level; a climb that crosses more
mounts than that (mounts stacked on one mountpoint) runs out and is refused path-unresolved (bound), which Find does
not model. enforce-plane R7; internal/bpf TestPlaneStepAHooksDecide's deep and mount cells, bpf/tests
TestPlaneWalkFailsClosed.

*Note 2026-09-29 (T15, step D; built, enforce-plane §2.11):* step D attaches at `socket_connect` and
`socket_sendmsg`, restricted to AF_UNIX, instead of (5)'s `unix_stream_connect` and `unix_may_send`. Those two run
after the path lookup and see the peer socket; the contract's rows (`tego_unix_names`, shared with tier 2's
`connect_unix`) and the supervisor's `/proc/self/fd/<n>` relay are keyed by the name the caller passed, which the
socket hooks see in the kernel's own copy, before the lookup, as `connect_unix` does on 6.7+; and `unix_may_send`
runs for every datagram of a connected socket too. So below 6.7 a name gets exactly the verdict it gets on 6.7+. Two
departures from (6) and (11), both for parity with `connect_unix`: the run is looked up by the socket's cgroup, not
the caller's, since the supervisor connects the agent's socket from the launcher's cgroup (enforce-cgroup-observe
§5 R1); and the hooks write no refusal sample, since the unix connect's or datagram's one ledger line is the
supervisor's (enforce-cgroup-observe §5 R7). The two programs are loaded only where the build did not load
`connect_unix`, so no name is decided twice; E54's P1 `socket_sendmsg` for inet sockets is unchanged.

*Note 2026-09-30 (P7, enforce-plane §10.1):* measured with a raw open+close loop (200,000 opens, one pinned CPU, the modes alternated over nine rounds, best round), 6.17.0-41 in a KVM guest, `record: summary`, over tier landlock: +938 ns (cgroup, LSM), +833 ns (cgroup, fmod_ret), +791 ns (bpflsm) for the worst of three paths (no row, a write path, a path seven components deep); `record: off` +88 to +281 ns. The two modes are indistinguishable at this resolution, so (11)'s cost ordering is withdrawn: neither mode is cheaper per open.

*Amended 2026-10-05 (ADR 0041, proposed):* the Consequence's "R15c's deny_write ... close
race-free" holds where a plane loads, and no plane-less tier is left deciding `deny_write` on copied names: since
2026-10-03 a non-empty `deny_write` set refuses launch at tier landlock and at tier cgroup's listener fallback
(agent-contract R20, enforce-landlock R5a). The default at those tiers, and a recorded opt-out, are
[ADR 0041](0041-race-free-supervisor-decisions.md) D8 (open when this note was written; decided in the note below).

*Amended 2026-10-05 (ADR 0041 accepted, D1 decided (a)):* the note above holds only under `fs.assurance: kernel`. By
default tier landlock and tier cgroup's listener fallback decide `deny_write` again on copied names (R15c), best
effort and disclosed (one compile warning per target; run_start `best_effort` `deny_write/default`). The
Consequence's race-free closure holds where a plane loads, as before.

*Note 2026-10-05 (the hook set as built):* (5)'s P1 remainder is built except the inet hooks. `bpf.PlaneHooks` holds 28 hooks: after steps A to D, `socket_bind` (AF_UNIX addresses only) and `socket_listen` (AF_UNIX, and inet TCP against the cgroup bind table) decide a declared `net.listen`, `ptrace_access_check` (ATTACH) and `ptrace_traceme` keep a trace inside the run and gen, `bpf` refuses every command of a governed task, and `key_permission` (optional) refuses unless `keyring: true`. `socket_connect`, `socket_sendmsg` and `socket_bind` for inet families stay out: network stays on the per-run cgroup programs and the supervisor. enforce-plane §1, §2.1, §2.2, R3 and §2.20 carry it.

*Note 2026-10-05 (residual stated):* (15) gains one residual. No hook is on `inode_setattr` or `file_ioctl`, and Landlock has neither, so a `deny_write` target's timestamps and inode flags are not protected: an agent that owns the target can set its atime and mtime with `utimensat(2)`, and can set flags that need no `CAP_LINUX_IMMUTABLE` (`noatime`, `nodump`) with `FS_IOC_SETFLAGS` or `FS_IOC_FSSETXATTR`. B's attribute hooks keep its mode, owner, xattrs and ACLs protected, and the file-op hooks keep its contents and name protected; mtime-based integrity checks over it are not. enforce-plane §9 carries the line.

*Amended 2026-10-05 (ADR 0023's acceptance note, correction of fact):* "Prerequisites on master: … 0023" was not
met when tier 3 was built: ADR 0023 was proposed, not built, and the fill's safety rested on enforce-plane R16's
(mnt_id, ino) check alone. It becomes true in two halves: the Landlock set's held descriptors and the ruleset are
owners at ADR 0023 C5, and the fill leases them across the iterator at C11b.

*Note 2026-10-05:* the process controls named in the review note on the hook set as built
have governed-run cells, in both modes and at tier bpflsm (enforce-plane §2.20, R3). They state what a reading of (5)
would not: Landlock's ptrace scope
answers an attach from the run to a task outside its domain before the plane in lsm mode, where bpf is last in the LSM
list, so the plane's `ptrace_access_check` refuses there only a task in the run's own domain that is outside its cgroup,
and `ptrace_traceme` under an unconfined parent is the plane's alone; `key_permission` is the contract's `keyring: true`
and nothing finer, per permission check; and `bpf` and `key_permission` are behind the seccomp filter's arms in a
product run, so a cell reaches them only through the test build's `TEGO_TEST_FILTER_OMIT`. (5)'s decision text and
residuals are unchanged.

*Note 2026-10-06 (KT5, enforce-plane §10.1):* (14)'s exception for contracts with `fs.ask` entries is measured by kill test 5 (`test/e2e/kt5-ask.sh`, results in `test/vm/README.md`). On the 6.17 guest's two boots and on six matrix rows, an `fs.ask` and a `net.ask` entry the workload never touches turned the pip build's 19 notifications at tiers cgroup and bpflsm into 2,509 and its run 160 to 692 ms slower (60 to 280 µs for each notification kept); the 20-step agent, whose run notifies twice, was within 12 ms; every cell was inside the allowance, which is the larger of 1% of wall time and 1 s, by its 1 s. The exception stands; its cost is a stated condition, which a workload of about ten thousand fs notifications a run would exceed, and the narrower filter that removes it (a filter arm that keeps only the write-opens whose path can match an ask scope) is not built.

*Amended 2026-10-06 (arm64):* (15)'s arm64 residual says the plane is unmeasured there until an arm64 row runs ADR 0017. A measurement of the plane itself no longer waits for that row: `ci.yml`'s `build-test-arm64` runs, as root on GitHub's arm64 runner, the plane's hook sets (`TestPlaneLoadsAndAttaches`, `TestPlaneStepAHooksDecide`), a run decided by it in fmod_ret mode (`TestPlaneRunEndToEnd`), doctor as root and the stress cell for the recorder's directory walk (`TestPlaneSeqcountStress`, enforce-plane §2.15), and fails unless each passed, with a fmod_ret cell among them. The decision text stands: the probe decides there and the fallback is expected until a log says otherwise, and nothing has run there yet. ADR 0017's conformance on arm64 is a later step of the same job, and what the first log shows is entered in enforce-plane R28.

*Amended 2026-11-02 (16), fmod_ret mode needs a kernel that does not preempt kernel code:* (2)'s fmod_ret mode is
offered only on a kernel whose preemption model never preempts kernel code (none or voluntary); doctor rules it out
before any load under full, lazy and RT preemption, and wherever nothing proves which model the kernel runs.
In fmod_ret mode the plane's programs are BPF tracing programs, which the kernel's trampoline runs under a per-CPU
recursion check (`bpf_prog_check_recur`, `__bpf_prog_enter_recur`, unchanged in the 7.x sources): a program already
active on a CPU is skipped there, a recursion miss is counted, and the hooked `security_` call goes on as if the
program had returned 0. Where the kernel preempts kernel code, a task preempted inside a plane program keeps it
active on its CPU, so every other task that reaches the same hook there before it resumes is decided by nothing. LSM
programs take no such check (`bpf_prog_check_recur` is false for `BPF_PROG_TYPE_LSM`), so LSM mode is not affected.
Measured 2026-11-02, one tier-cgroup run opening a `deny_read` file in fmod_ret mode: on 6.17 booted `preempt=full`,
16 processes made 320,000 opens and 87,075 of them succeeded (`tego_fmr_file_open` counted 87,085 misses); under lazy
preemption (Fedora's 7.0 default, `Dynamic Preempt: lazy`, and 6.17 booted `preempt=lazy`) eight processes opening
it beside eight spawning `/usr/bin/true` opened it 2,809 and 2,313 times in 20 s, which no privilege and no
`io_uring` were needed for; under 6.17's default voluntary preemption no open succeeded in either workload and no
program counted a miss. The run ended with exit 0 and a verified chain each time: nothing recorded the bypass.
Kernels from 7.0 offer x86_64 and arm64 (which have lazy preemption) only full and lazy (`preempt=none` and
`voluntary` are refused), so on those architectures fmod_ret mode ends with 7.0: tier cgroup there needs `bpf` in
`lsm=` for a plane mode, else it decides on the fanotify listener, and doctor says which and why.
Doctor admits the mode on proof alone, and refuses it on any doubt (`internal/doctor` preempt.go; *revised
2026-11-03*, after a review found a build's default, a kernel log line and a boot line each standing in for a live
mode they do not prove: a dynamic kernel booted `preempt=full preempt=bogus` read as its voluntary default, and a
voluntary default read where debugfs was not mounted). A build that is not PREEMPT_DYNAMIC must have a readable config
(`/proc/config.gz`, `/boot/config-<release>`, `/lib/modules/<release>/config`) setting `CONFIG_PREEMPT_NONE` or
`CONFIG_PREEMPT_VOLUNTARY` and none of `CONFIG_PREEMPT`, `CONFIG_PREEMPT_LAZY`, `CONFIG_PREEMPT_RT` and
`CONFIG_PREEMPT_DYNAMIC`, with no PREEMPT flag in `uname -v`. A PREEMPT_DYNAMIC build (by `uname -v` or its config)
must have `/sys/kernel/debug/sched/preempt` readable now, selecting none or voluntary; the boot line, the build's
default and the kernel log are not read. Debugfs not mounted, or refused by lockdown, refuses the mode, with LSM mode
and mounting debugfs as the fixes. The reading is never kept: every probe reads it, and a reused answer is held to a
fresh reading before a run or an adoption takes fmod_ret mode from it: a pinned build's answer (`adoptStillAdmitted`),
a run-probe cache hit, which probes when the reading differs from the one the answer was kept under
(`planePreemptCurrent`, `TestACachedPlaneAnswerIsHeldToTheKernelsModeNow`), and `tego agents --follow --adopt`'s
prepared boundary backend, which is prepared and selected again (`preparedAdoption.fmodRetLapsed`,
`TestGuardSelectsAgainWhenFmodRetLapses`).
A test build's `TEGO_TEST_PLANE_PREEMPT=waive` (`internal/doctor` preempt_testhook.go) waives the precondition so that
CI's root suites keep exercising fmod_ret mode's decisions on GitHub's 7.0 runners, as they did before it; a product
build never reads it. A run under the waiver can meet the skip; there `TestPlaneSeqcountStress` measures the directory
walk and counts its wrong allows without holding them (no count of the kernel's skips can tell a skip-made wrong allow
from a plane fault), and every other plane test holds them to none, as before; the stress cell holds them to none
wherever the mode is admitted without the waiver.
What this amendment leaves open, stated rather than watched (docs/GAPS.md C53): root switching a dynamic kernel's
mode while a run or an adoption lives is not seen by it (root is outside the threat model; the next run or adoption
reads the mode again); recursion misses are not detected at run time; and the tier-2 recorder's fexit programs
(ADR 0016) are tracing programs too, skipped the same way in both modes on a kernel that preempts kernel code, so they
can drop records with no `tego_lost` count. Detection, with an adoption frozen rather than released when it fires, is
a follow-up.
*Note 2026-11-11 ([ADR 0148](0148-skipped-deciding-and-tracking-programs.md)):* "LSM programs take no such check, so LSM
mode is not affected" holds only on kernels from 6.2 (6.1.54 in the 6.1 series), where `bpf_prog_check_recur` is false
for LSM programs; before, `__bpf_prog_enter` checks every trampoline program, LSM ones included. Doctor now reads the
running kernel's `/proc/kallsyms` for `__bpf_prog_enter_recur` and, where it is absent, admits LSM mode only where kernel
code is not preempted, as fmod_ret mode. Nor does it hold for the exec pin check both modes attach as a tp_btf program
on `sched_process_exec`: from 7.0 a tracepoint calls its probes under `srcu_fast` with only migration off, so where
kernel code is preempted that program can be skipped, and doctor withholds the exec pin claim there. The detection this
amendment left for a follow-up is ADR 0148's: a run reads the skip counters of the programs its rules rely on, is ended
when one moves, and records it; an adoption first reports after run_start, then at most once a minute plus polling
and scheduling delay, and is not ended or frozen.
(15)'s arm64 residual: GitHub's arm64 runner's 7.0 kernel is built `SMP PREEMPT`, so fmod_ret mode is ruled out there
and `build-test-arm64` checks doctor's refusal; of the 2026-10-06 amendment's plane run, the directory walk's stress
cell still runs there in fmod_ret mode under the waiver, required, and the end-to-end and rename cells no longer do.
*Note 2026-11-26 (the arm64 runner's LSM list):* the runner image moved from 7.0.0-1017-azure to 7.0.0-1020-azure, built
`SMP PREEMPT` with `CONFIG_PREEMPT_LAZY=y` as before but booted with `bpf` in `/sys/kernel/security/lsm`. Doctor there
still rules fmod_ret mode out for the preemption and now selects lsm mode (tiers 2 and 3 decide opens in the kernel):
the kernel names `__bpf_prog_enter_recur`, so LSM programs take no recursion check and are not skipped under
preemption (the 2026-11-11 note). The product's rule did not change and holds; `build-test-arm64`'s expectation of the
fanotify fallback described the old image only. The step now follows doctor's own selection: fanotify leaves the plane
tests out as before, lsm requires doctor's lsm line to be ok and tested and each plane test to pass its lsm cell, and any
other selection fails the step. Where the plane tests run in lsm mode the waived fmod_ret stress cell is not run.

### CI portability amendment (2026-11-04): built-in walk verifier form

ADR 0113's protected-name ancestry check now follows the global-subprogram plus
`bpf_loop` callback form of the filesystem walk. Its dentry is passed as a scalar
through the task's existing scratch field; its result packs the matched rule and
match class without a trusted-pointer argument. The 64-level bound and protected
name/peer semantics remain. The verifier's existing instruction budgets remain,
including socket_listen's separately measured budget. The native Unix peer's
inode and link count use the selected probe/readonly reader throughout, rather
than dereferencing an address returned by `bpf_probe_read_kernel`.

The `capable` hook recognizes only a kernel-installed credential override for
backing filesystem work (ADR 0055's CI portability amendment), never an io_uring
personality: an io thread or a task with an io_uring context keeps the floor. The
task's own CAP_SYS_ADMIN refusal remains mandatory, including in fresh user
namespaces.

A native terminal bind result with no kernel permission marker stays `observed`,
`unmatched`, with the actual syscall return, unknown authority and an unavailable
name, and now explicitly counts `bind-metadata-missing`. A copied supervisor
attempt cannot replace that missing evidence. ADR 0113's early, frozen pathname
lookup errors are instead supervisor-owned completions: ownership is saved
before the errno is returned, the supervisor records the result and the terminal
producer's duplicate is suppressed. The lookup-failure regression requires one
such correctly owned line in every mode, with no metadata-gap or waiver
exception. This does not change fmod_ret's preemption admission rule.

### RHEL 9 syscall outcome context correction (2026-11-05)

`tego_bind_result` is a `BPF_PROG_TYPE_TRACEPOINT` program attached through
`link.Tracepoint` / `BPF_LINK_CREATE(BPF_PERF_EVENT)` to
`syscalls:sys_exit_bind`. It and `tego_listen_result` emit actual terminal results
and clear the per-task listener marker, including failed operations. They remain
mandatory for an explicit listener policy. They were added in a498c3bf6
(2026-10-04), before the product rename in 2836e5bb1
(2026-10-24). Public v0.1.0 (commit 309cead) includes them with the faulty context.

The fault is CO-RE against `trace_event_raw_sys_exit`, which describes
`raw_syscalls:sys_exit`, rather than the individual syscall event. In the exact
matrix kernel, AlmaLinux/RHEL 9's 5.14.0-687.65.1.el9_8.x86_64, the backported
`trace_entry.preempt_lazy_count` makes the common header 12 bytes. BTF places the
raw event's `long id` at 16 and `ret` at 24. The individual event's `int nr` is
at 12 and `ret` at 16; its size is 24. A CO-RE load at 24 therefore exceeds the
event's extent. `perf_event_set_bpf_prog` rejects that access with `EACCES`,
rendered by cilium/ebpf as `cannot create bpf perf link: permission denied`.
This is neither missing perf-link support nor a lockdown refusal: in the same
integrity-locked guest, a minimal tracepoint program reading offset 16 attaches
and one reading offset 24 fails. The unmodified network-control suite reproduces
the latter error. Tracefs's format and both BTF types agree on the distinction.
The kernel producers and bound check are in
[`trace_syscalls.c`](https://github.com/torvalds/linux/blob/v6.12/kernel/trace/trace_syscalls.c)
(`perf_call_bpf_exit`) and
[`events/core.c`](https://github.com/torvalds/linux/blob/v6.12/kernel/events/core.c)
(`perf_event_set_bpf_prog`).

Use `syscall_trace_exit` for bind, listen, execve and execveat outcomes, retaining
CO-RE against the individual trace record layout. The two exec hooks had the same
bug but took the optional, disclosed fallback instead of failing preparation.
On supported layouts no hook is skipped by this correction and no enforcement
or recording property is traded away.
Existing missing-hook refusals and optional exec fallback disclosures remain.

Review follow-up: the trace record is not the `syscall_tp_t` BPF wrapper supplied
by `perf_call_bpf_exit`. All supported wrappers supply an eight-byte return at
16, but an enlarged trace record could relocate the CO-RE read to 24 while its
32-byte extent still passes the perf attachment bound check. Before loading or
adopting any selected syscall-result program, the runtime now reads that event's
tracefs `format` and requires `ret` at offset 16, size 8. Doctor applies the same
check before loading either the real hook or a stand-in. A divergent, missing,
malformed or unreadable return layout is a hard refusal with the event and plain
reason, including for present optional exec events; it cannot become the optional
attachment fallback. Doctor and the run's tier derivation withhold root tiers
when any of these hooks fails the layout check, including listener rows that
otherwise only describe optional network capabilities. The runtime checks only
selected hooks, so an unselected listener imposes no format dependency there;
truly absent optional exec events retain their existing disclosed fallback.
`TestSyscallResultContextRejectsUnsupportedLayouts` covers divergence and missing
returns for all four programs. Doctor's
`TestSyscallResultContextRefusalWithholdsTierBeforeLoad` proves no object or
stand-in loads and tier rejection keeps the reason; the runtime's
`TestSyscallResultContextRefusalPrecedesLoadAndAdoption` proves both spec paths
refuse before a collection can be loaded or pins adopted. This narrows admission
on unverified layouts without removing an enforced property on supported ones.
The regression relocates the actual compiled return loads against synthetic
8-byte and RHEL 12-byte headers in both probe and readonly objects: the previous
objects fail all eight RHEL cases by reading offset 24, and the corrected ones
read offset 16 throughout.

The historical support claim needs narrowing: v0.1.0's root-tier contracts with
`net.listen` failed before the agent started on this RHEL layout. Ordinary
outbound-only contracts did not require the listener hooks. Neither the kernel
minimum nor a no-op doctor attachment probe established the full listener path.
TIERS, CAPABILITIES and GAPS now carry that distinction.

The requested `TestPlaneExecProcDirOracle` also had a separate RHEL fixture
failure, present in the original matrix log: this kernel permits the caller to
list `/proc/1/fdinfo`. It lacks the directory's newer `proc_fdinfo_permission`
check, so the test's inaccessible-directory premise does not hold. The test now
probes the listing directly as the caller before choosing its fixture. When
fdinfo is public it uses root's `/proc/1/fd`, retaining all three EACCES results
and the no-`exec_missing` assertion in every mode and contract. This is DAC
coverage on RHEL; the fdinfo permission-hook oracle remains covered on kernels
that deny that listing. The test logs this distinction without skipping. This
changes no product policy and adds no authority beyond the kernel's own.

KVM validation (2026-11-05): all ten affected network, listener, exec-outcome
and proc-directory suites passed in every cell below, with no suite or subtest
skipped. The compiled-context relocation regression also runs without root.

| Matrix kernel | `lsm-bpf` boot | `default-lsm` boot |
|---|---|---|
| `rhel-9`, `5.14.0-687.65.1.el9_8.x86_64` | 10/10 | 10/10 |
| `fedora-7.0`, `7.0.14-201.fc44.x86_64` | 10/10 | 10/10 |

The guests used the matrix's `lockdown=none` setting, one guest at a time, with
3 GiB each. Fedora's fmod_ret cases use the matrix's explicit test preemption
waiver; this is a compatibility regression check, not product preemption-safety
proof. The RHEL fixture's DAC limitation above remains. Other matrix failures,
other kernel updates and live distro LSM policy are outside this proof.

### Verifier budget amendment (2026-11-10): one kernel family charges the plane more

The plane's root tests hold each program's verified-instruction count to 20,000, the figure set against T0's form d
(391-896 per program on 5.14, 6.1 and 6.17). On Fedora 44's 6.19.10 every walk-calling program exceeded it, up to
63,939 (rd) and 28,681 (pr), with the same object bytes whose largest program verified in 13,819 on 5.14 and 6.12,
14,562 on 6.18 and 6.19.3, and 19,834 on Fedora's 7.0.14. Measured in guests with one test binary: mainline 6.19.3
verifies rd file_open in 11,367 and mainline 6.19.4 in 59,827, the Fedora figure exactly, as do 6.19.10 and
6.19.14. The one bpf_loop-specific verifier change between 6.19.3 and 6.19.4 is the stable backport de2f14d97bda of
f597664454bd ("bpf: bpf_scc_visit instance and backedges accumulation for bpf_loop()"), which makes the verifier
treat every bpf_loop callback as a loop for state accumulation. T0's spike shows the same split: its bpf_loop forms
grew (d-rd 1,032 to 3,789, d-pr 655 to 1,919, c-rd 1,975 to 7,507) and its plain-loop forms did not move (a-rd
248,374 and b-pr 67,514 on both). The commit was not isolated by building a kernel without it; 6.19.4 also carries
65d114b5270b (sync_linked_regs id preservation), which does not touch bpf_loop and would not leave the plain-loop
forms unchanged. Fedora's 7.0.14 and 7.2.9 carry f597664454bd and verify the plane in 15,741 and 14,918 (rd
file_open), so 7.0 offsets it by some change not identified here. The real plane loads on 6.19.10: root `tego
doctor` reports tier bpflsm with every hook loaded, and the kernel's own limit is 1,000,000.

The budget is now per kernel family (`internal/bpf/plane_budget_integration_test.go` `planeCharges`): 20,000
everywhere except Linux 6.19.4 to 6.19.y, where it is scaled by what that family charges the same bytes against
6.19.3, per reader: 87,817 (rd, 63,939 / 14,562) and 49,527 (pr, 28,681 / 11,582), the headroom 6.19.3 has. T0's
plain-loop walks alone cost 248,374 (a-rd), 289,281 (b-rd) and 67,514 (b-pr) there, over those budgets. Form a-pr
(16,338 there) is cheaper than the larger pr programs on that family, so no budget there tells it apart; it still
fails on the other kernels. The family is a release range because the change came by stable backport, which no BTF
type marks; a distribution kernel elsewhere that took it without 7.0's offset fails with its counts logged.

Rejected: scaling by T0's form d walk measured on the running kernel. It tracks this family (d-rd 3,789) but not the
plane elsewhere: RHEL 9.8's 5.14.0-687.61.1 verifies d-rd in 2,975 and Fedora's 7.0.14 in 2,179, while the plane
there costs what it costs on 6.12, so the rd budget would have loosened to 70,331 and 51,514 on those kernels
(7.0 is the hosted runners' kernel), and on RHEL 9.8 a plane program whose walk became form a-rd (35,855 alone on
5.14 in T0) would have passed. socket_listen keeps its own 64,000, which 6.19.4 did not move.


### Verifier budget amendment (2026-11-21): the live blocks' walk

ADR 0124's amendment of 2026-11-21 gives every plane fs program a second form-d walk, the live blocks'
(`tego_block_decide`, a global function verified once per program, walking to the namespace root). One test binary
at 858f6def7 measured the largest walking program at 16,864 on 6.17 (was 13,804) and 24,167 on Fedora's 7.0.14 (was
19,834, so the old 20,000 had 166 to spare there); 5.14 (RHEL 9.8) and 6.12 (Debian 13) verified the same objects
(6392c64b3) in at most 19,171. The budget is now 20,000 plus `planeBlockWalkBudget`, 8,000, on every kernel; the 6.19.4 to 6.19.y
family keeps its scale on the 20,000 and adds the 8,000 unscaled (95,817 rd, 57,527 pr), since scaling the sum would
lift the pr budget over form b's bare walk (67,514). T0's cheapest loop-form walk alone, a-rd at 35,855 on 5.14, still
exceeds 28,000. Not measured: the block walk on 6.19.4 to 6.19.y, which charges bpf_loop callbacks as loops without
7.0's offset; a program there over its budget fails with its counts logged, the sign to measure that family again.

### Verifier budget amendment (2026-11-24): the live blocks' walk measured on 6.19.4 to 6.19.y

The 2026-11-21 amendment left the block walk on Linux 6.19.4 to 6.19.y unmeasured, and said a program over its budget
there is the sign to measure the family again. Fedora 44's 6.19.10-300.fc44 (a guest, one test binary, the objects at
6392c64b3) did: the largest rd program (fmod_ret `path_rename`; lsm `path_rename` 100,292) verified in 100,417 and the
largest pr program in 59,387, over the 95,817 and 57,527 the amendment set, five programs each (`path_rename`,
`path_link`, `path_unlink`, `path_symlink` and the fmod_ret rename), 10 over budget in all. The kernel loaded and
attached every program (its own limit is 1,000,000), and seven other kernels passed with room (5.14, 6.1, 6.8, 6.12 on
Debian 13 and RHEL 10, 6.17, 7.0). The walk costs about 36,500 (rd) and 30,700 (pr) there, not 8,000: the cause is the
one the 2026-11-10 amendment names, since this family verifies a bpf_loop callback as a loop, and the block walk is a
bpf_loop callback with a body (the map lookup, the identity check, the mount step) several times a bare walk step's.

Chosen: record the measured count and a stated headroom rule per family, not a cost cut. The family's budget is the
count measured there plus 10 %, rounded up: 110,459 (rd) and 65,326 (pr)
(`planeMeasuredHeadroomPercent`, `planeCharge.measured`). The headroom is stated because it has a ceiling here: form b's
bare walk costs 67,514 on the family, 13.7 % over the pr program as measured, and the pr budget has to stay under it
(the test holds that, and holds rd under form a's 248,374). Verifier counts of one object on one kernel build do not
vary, so the 10 % is room for the family's other releases, not for noise; the kernels that need no scale keep 28,000,
16 % over the largest of them (24,167 on 7.0.14). A regression still fails: the test checks that a program grown by
11 % is over the budget on both readers, and that the measured counts are inside it. The earlier scaling by 6.19.3's
ratio plus an unscaled 8,000 is gone, since it described a walk that costs 8,000 on a family where it costs 30,000 to
36,000.

Rejected: cutting the block walk's cost. It would mean changing `tego_block_decide`'s or the step callback's source
(for instance a cheaper step, or fewer iterations), regenerating the objects and showing that the decision logic is
unchanged, and then verifying the new objects on a 6.19.4+ kernel, where the cost appears; this host runs 6.17 and
the verifier there does not show it, and no guest was free. A cut made without that measurement would be a guess
about a kernel the repository cannot reach here, and the allowance protects headroom under the kernel's one million
limit, which the family keeps by a wide margin (110,459 against 1,000,000). If a later change wants the room back, the cut goes through
`scripts/check-bpf-objects.sh` (`make gen` in a clean copy must reproduce `internal/bpf`) and a guest run on this
family.

Not measured: mainline 6.19.4 and 6.19.14 with the block walk (they were measured before it, at 63,939 and 28,681);
they take this family's budget, and a program there over it fails with its counts logged. 6.18 and 7.2.9 were
not measured either; `test/vm/measure-plane-verifier.sh` runs the plane's load test on every kernel under
`~/.cache/tego-vm/kernel` and prints each program's count beside the budget. The paths of the live blocks that had unit
tests only are driven in a root run by the 2026-11-25 amendment below; arm64 has no run at all.

### Verifier budget amendment (2026-11-25): socket_listen's family budget, and the live blocks' paths run on a real kernel

`socket_listen` is the plane's largest program (6,872 instructions of its own: the listener checks, with the unix listen
reason and marker inlined) and walks no path, so form d's figures say nothing about it. Its budget was one flat 64,000,
set on 2026-11-02 when GitHub's 7.0.0-1017-azure verified it in 43,850. The counts of one object by kernel (one test
binary, 2026-11-24, both plane builds): at most 18,892 on every kernel measured from 5.14 to 6.19.14 (RHEL 9's 5.14
18,248, Debian 12's 6.1 18,892, Ubuntu 24.04's 6.8 18,717, 6.12 18,248 to 18,296, 6.17 18,296, mainline 6.18 to 6.19.14 18,352,
Fedora's 6.19.10 18,322), and 43,797 to 44,023 on 7.0 and later (Fedora's 7.0.14 44,023, Ubuntu 26.04's 7.0.0-38
44,023, Fedora's 7.2.9 43,880). A flat 64,000 let a 6.x kernel take 3.4 times its count unseen, which is what a body
that left form d would cost.

Why 7.x counts it 2.4 times higher is not a property of the listener's code, and the count says what it can: the
same kernels count `socket_bind` 4.6 to 4.9 times higher (3,019 to 14,796), `unix_may_send` 2.4 times (4,222 to
10,106), `mmap_file` and `file_mprotect` 2 times and the path programs 1.6 to 1.8 times (`path_unlink` 13,867 to
22,714; counts of 6.18 against 7.0.14), while the largest path program costs far less on 7.0 than on 6.19.4 to 6.19.y
(24,167 against 100,417). So the whole plane is verified at a different price on 7.x, not this program. For
`socket_listen` the verifier's own statistics on 6.19.14 and on 7.0.14 are 18,352 instructions processed with 703 states
(peak 703) and 44,023 processed with 1,231 states (peak 738): the program is walked 2.4 times as often for 1.8 times
the states and a peak no higher, so on 7.x the same branches are explored on more paths and the states are released
sooner. Which change in the 7.0 verifier does this (its pruning of equal states, or what it counts as live) is not
shown by these counts; the budget does not depend on it.

Chosen, as for the path programs: the budget of each family is the count measured there plus 10 %, rounded up
(`planeListenFamilies`): 20,782 for kernels before 7.0 and 48,426 for 7.0 and later, 44,096 (the 2026-11-02 count)
inside it. A release the test cannot read is held to the first. A program grown more than 10 % fails, and a program
that costs what 7.x counts it is over the budget of every earlier kernel. The same test now fails a plane program whose
count the kernel does not give (a kernel of 5.16 or later; RHEL 9's 5.14 reports it) instead of skipping it:
`planeHeldToBudget` is the one place the plane tests hold a program to its budget. arm64 verifies the same bytecode, but
no arm64 kernel has been measured.

The live blocks' paths that only unit tests reached are run on a real kernel by `internal/runtime`'s
`TestRootLiveBlockIdentityMismatch` (a file's row and a name row's directory with their identity changed in the slot's
map: refused whatever class was asked, and the identity-mismatch counter moves), `TestRootLiveBlockPathUnresolved` (a
file the contract allows more than 64 levels from the root fails the block walk once any block is in the slot, and not
before or after), `TestRootLiveBlockDormantBlockWaitsForItsInstant` (the rows of an unblocked-for-a-while block hold a
`from_ns` in the future, read back, and nothing is refused until it passes) and `TestRootLiveBlockNameKeys` (two names
of one length and first 32 bytes share a key, and a key another row holds makes the fill answer DUP, so the class is
refused whole). Not run on a real kernel: a run that gives out all 16,383 block ids (a unit test holds the count; the
refusal it ends in is the class overflow the full map shows), a collision of two names over the whole 63-bit hash
(the DUP answer is shown by changing a row's identity), and arm64. The overflow of a run's ids is named by the last
id, which is also the last block's own, so a refusal that names it may be that block's or the overflow's.

### Startup prerequisite order amendment (2026-11-17)

A run checks the contract and caller before asking the kernel which backend can
serve them. Previously `internal/cli` probed first and `runtime.newRunner` then
refused prerequisites that needed no capability answer. On the pinned Ubuntu
6.17 image a cold invalid-parent refusal waited 10.39–12.38 seconds for probes;
on Fedora 7.0 it waited 4.83–7.94 seconds. No agent ran in those cases.

`runtime.Preflight` now shares those prerequisite checks with `newRunner`. The
order is flags, trusted configuration and compilation; structural launch inputs,
caller identity, recorded extras, compiled HTTP/proxy policy and limits, network
policy and inherited streams, asks, agent identity, and explicit harness socket
requests; status-file eligibility,
canonical contract copy and chain-anchor eligibility; then machine probing and
backend selection. The first failing check in this order supplies the refusal.
Thus an invalid parent wins over an unavailable machine tier, while an invalid
flag still wins over the parent. Every refusal remains exit 125 except existing
flag/schema exit codes. The CLI retains the parent and stream snapshot it checked
and passes it to Run.

The rule table's tier is a compiler hint, not a kernel capability answer. Network
backend requirements, ask-read's landlock requirement, observe restrictions and
final capture requirements remain checks of the selected backend. In particular,
`AtTier(landlock)` can convert uprobe capture to the forwarder; preflight must
allow that possibility rather than refuse a valid fallback. Run repeats the
shared prerequisites and validates the actual backend before acquiring resources.
File/anchor operations retain their later checks too; preflight does not turn an
earlier observation into authority over a subsequently changed file.

An otherwise admissible request retains every machine probe, actual-program
load, attachment, exercise and known-answer cell. No refusal or best_effort
condition is removed by this order. A successful preflight
is never a capability proof, and does not populate a cache. Cache keys, fault
handling and kernel-object ownership remain those above.

An enforcing CLI start also owns a one-second delayed stderr note while checks
and program preparation are pending. It stops and joins the timer before the
Started callback releases the agent, and on every return or panic. Fast starts
print no wait note. The note uses the existing diagnostic writer and bracketed
code, with no stdout output or additional process; it is independent of verbose
and terminal start/end notices. A cached answer can still require expensive
runtime loads once the separate loaded-build linger ends.

Literal socket paths for an explicitly declared Claude harness, and `%R` for an
explicitly different harness, are also contract-only prerequisites. Their shared
request check precedes probing. A private `%R` directory still needs actual
provisioning and its path budget is checked again afterward. An `auto` harness
stays at that runtime check: an adapter can replace argv, so the final command can
resolve to a different harness than the compiler's hint. Preflight must not refuse
that valid provision. The live/io_uring contradiction is already refused by
compilation; its runtime backstop remains unchanged.

The status-file eligibility precheck releases its directory descriptor before
probing. The real writer is opened and revalidated at its original post-selection
point and retains its directory only for the run. Moving a held writer earlier
would add a descriptor to the probe's resource requirement. The regression checks
that no descriptor for that exact directory is live in the probe callback and
that the runtime still receives a writable, revalidated status sink.

### Listen amendment (2026-11-23, D28): a net: section with no net.listen refuses a TCP listen in the plane

`socket_listen` returned 0 for every listen of a run whose slot header lacked `TEGO_SLOT_LISTEN_DECIDES`, that is, with
no `net.listen`. Under a `net:` section the supervisor refuses a TCP `listen(2)` on its own (`handleListen`, rule
`unmatched`), since Landlock's `BIND_TCP` never sees the autobind of a listen with no bind. A ring's `IORING_OP_LISTEN`
(Linux 6.11+) reaches `security_socket_listen` through `__sys_listen_socket` with no listen syscall and so no seccomp
notification, so its autobind took an ephemeral port on every address with nothing to refuse it (GAPS C44's io_uring
half).

Decided. With the header's net flag (`TEGO_SLOT_NET_DECIDES`, a `net:` section) set and its listener flag clear,
`socket_listen` refuses a listen on an AF_INET or AF_INET6 socket other than UDP's (TCP, MPTCP, SCTP, any other protocol): `-EACCES`, reason `net-not-allowed`,
rule none, and the plane's own sample when the current task is the run's, as the listener policy's refusals are written.
Every other listen returns 0 as before: a unix listen, which `handleListen` leaves to the contract's absent list, and a
UDP socket's, which the kernel answers `EOPNOTSUPP` (the supervisor admits only UDP among inet listens, and the
`LISTEN_DECIDES` branch refuses every inet protocol but TCP; an MPTCP socket autobinds as a TCP one does, so a test of
"protocol is not TCP" would pass the one listen that matters, found in review); with no `net:` section nothing is decided. No new slot flag: net
flag set and listener flag clear is exactly "a `net:` section and no `net.listen`", the two predicates the supervisor
reads (`NetSocketPolicy().Restricted`, `RuleTable.Listen == nil`), so the plane and the supervisor cannot drift apart.
It is an inet-not-UDP arm ahead of the `LISTEN_DECIDES` return; a list, `net.listen: []` included, is decided as before.
Fail closed: a header with the net flag and no listener flag never passes a listen on an inet socket other than UDP. The record minor stays 41.

Rejected: refusing at launch every `io_uring: true` run with a `net:` section and no `net.listen` (it breaks every ring
client that never listens, which must then write `net.listen: []`), and keeping the compile warning (it closes nothing).
The warning `io-uring` for this case (2026-11-02) is removed, since its claim, that nothing refuses the ring's listen,
is no longer true.

Reach, stated. `io_uring: true` is a compile error where a contract may land at tier `cgroup` or `bpflsm` (ADR 0113),
and tier landlock and the fanotify fallback keep io_uring `ENOSYS`, so `tego run` starts no ring where a plane decides.
The rule is the plane's own floor: it holds for a ring in a run's cgroup whenever one exists, and it is what ADR 0113's
refusal may be lifted on. It is proved through the backend's `Prepare` and the plane's hook cells, not through a ring
workload under `tego run`. Before Linux 6.11 no ring listen exists (`io_uring` completes it `EINVAL`); the cells check
that answer there and `listen(2)` is refused on every kernel.

Verifier: the added arm is a few instructions in `socket_listen`, which has its own budget (64,000; `planeListenVerifiedBudget`).
See the measured counts per kernel in the guest proof.

### Retry amendment (2026-11-24): a mode that fails on a row is probed once more, and two answers that differ are a fault

(3) says a mode is selected only when every hook counted and that the result is cached per boot and build. A mode that
failed its probe without a fault was therefore cached as failed for the whole boot (`recordWith` keeps every answer but
a Faulted one), so one false answer cost the machine the stronger plane until reboot. On 2026-11-24 a guest run of the
root suites failed the `lsm/key_permission` row once in a boot of dozens of lsm probes: a goroutine of the
probe's own key fixture most likely moved to another thread and read an EACCES as the hook's refusal (inferred, not seen). The fixture is fixed
(the doctor probe fix); the cost of the next false answer from anywhere else is the same, and `R21`'s concern, that a hook which
decides intermittently must stay visible, is not served by a mode cached as failed on one sample either.

Decided (2026-11-24). When a mode's probe fails on a row verdict, that is, its programs loaded and
attached, its probe syscalls ran, and a row's inside or outside answer, or its run count, was wrong, and nothing
faulted, doctor probes that mode once more (`probePlaneModeTwice`, planeretry.go).

- The second probe fails the same rows the same way (each row's load, attach, run, inside and outside answer): the
  failure is real and is recorded and cached exactly as before. The cost is one extra probe of that mode, once per
  boot, since the failure is cached.
- The two answers differ in any row, the second probe passing included, or the second probe could not finish: the mode
  is Faulted. It is not selected in this run and not cached (the next run probes again), and both probes' rows are in
  the answer: `plane.modes[].probes` in `--json`, the words of each differing row in the mode's detail (the tier's
  "missing" line and the plane clause of D7's line), and a line in tego.log (`tego doctor`) or on stderr and in
  tego.log (`tego run`). A mode whose first probe failed is never selected on the strength of the second.
- Not retried: a load or attach error, which the kernel repeats (`planeProbeFailed`); a failed scope or known answer; a
  mode that faulted; a mode that passed.

This keeps (3): the second probe only decides whether the failure is recorded as the mode's answer or as a fault, and
a mode is still selected only when one probe saw every hook count. It keeps R21's visibility: an intermittently
mis-deciding hook gives two answers that differ, which is now a fault with both row sets, where before it was either a
cached failure of one sample or, if the unlucky sample was a pass, a selected mode. It does not make the plane
stronger on a hook that decides wrongly every time, and it never turns a failed mode into a passed one.

Cost. A mode that does not fail is probed once, as before. A mode that fails on a row costs a second probe: the cold
attribution of 2026-10-19 (the enforce-plane component note, "Cold attribution") measured the plane probe at 3.5 to
4.0 s a mode on 6.17 guests, closing the mode's links 3.1 to 3.3 s of it; on 7.0 and 7.2 the same teardown takes 70 to
107 ms. This has not been measured again for this amendment. It is paid once per boot and build only when
both probes fail the same way, since that failed answer is then cached. A mode that answers differently each time
(its first probe fails and its second passes or fails other rows) is Faulted and nothing from the plane is cached
then (`recordWith` drops the whole plane answer), so every run probes that mode twice and the other mode again, at
the cost above, until the answers agree or the boot ends. The known answers' cache (`planeknowncache.go`) is separate: it keeps only cells that
matched, and is read by a later probe as before.

### Probe amendment (2026-11-24): a run stops at the mode selection takes

(3)'s probe loads every hook of each mode, and a run's probe now stops after the first mode that selection takes:
under `bpf.plane` auto or lsm, a LSM mode that passed every hook is selected whatever fmod_ret mode would answer, so a
run does not load or probe fmod_ret mode (`planeDecides`, `probePlaneModes`). Nothing weaker is selected: a mode is
still selected only when every hook counted, selection is the same walk over the modes that were probed, and the
result is equal to that of the probe of both modes for every pin and every pass or fail of the two modes
(`TestStoppingAtTheSelectedModeNeverChangesSelection`). Where LSM mode failed or was ruled out, under a pin naming
fmod_ret, or for `tego doctor` (which keeps no cache and reports each mode), both modes are probed as before. The
run-probe cache's key does not hold `bpf.plane`, so an answer that holds LSM mode alone answers a run under auto or lsm
only (`PlaneState.answers`); a run pinned to fmod_ret probes and keeps the fuller answer. The saving is the second
mode's load, exercise and link removal, which on Linux 6.17 is a kernel grace period per tracing link; it is not a
claim about kernels that remove links quickly, where it is a fraction of a second.

How the retry and the stop compose. Each mode's probe is `probePlaneModeTwice` around `probePlaneMode`, and
`probePlaneModes` decides after that whole answer whether to go on. A mode that passes its first probe is not probed
again, and on a run that stops at it the later mode is not probed. A mode that fails on a row verdict is probed a
second time before the next mode is probed, and `planeDecides` is false for any mode that is not OK, so the next mode
is always probed after a failed or Faulted mode. The four outcomes under `bpf.plane` auto, for a run (a cache is kept):
LSM passes: one probe, fmod_ret mode is not probed, the answer holds LSM mode alone and is cached. LSM fails twice the
same way and fmod_ret passes: three probes, the answer holds both modes, LSM mode failed (cached as failed) and
fmod_ret mode is selected, and the whole answer is cached. LSM answers differently: LSM mode is Faulted with both
probes' rows, fmod_ret mode is probed and, if it passes, selected, and nothing is cached, so the next run probes again.
Both fail: LSM twice, fmod_ret twice, no mode selected (fanotify), the answer is cached unless one of them is Faulted.
`tego doctor` probes every mode and applies the retry to each.

### Probe amendment (2026-11-24): probing D7's tier rows together is designed and measured, not shipped

D7 (the tier rows' program loads) is probed one row after another. A version that asked up to four rows at once, so
that one row's load overlaps another's close, was designed and built, with the rule that a row that did not complete is
asked again alone after every other row has closed and that second answer is kept. It was measured in one guest, in
alternating rounds with a control that changes nothing: its gain was inside the measurement noise. It is not part of
the probe. The probe a run makes is as before this note, except for the stop at the selected mode (above, "Retry
amendment"). A later release may take the design up again if a clean measurement separates it from the noise.

### Run-probe cache amendment (2026-11-27): a machine half and a process half (public issue 64)

The run-probe cache kept one answer per boot, build, binary and asking process, and the asking process's key held its own
cgroup. Every terminal tab, service and new cgroup therefore paid the kernel check again: about 12.7 s of the 18.5 s cold
start on 6.17 in a two-CPU guest, the probe's D7 loads (7.8 s) and the decision plane's probe (4.8 s). Almost none of it is
about the asker. What the kernel's hooks do, and whether the verifier accepts the real programs and the plane's rig, is the
same for every root process that holds every capability in the initial user namespaces; what depends on the asker's place is
small. The answer is therefore kept in two halves for such a process. Any other process keeps one whole entry under its whole
key, exactly as before this note.

**The two halves.**

- The MACHINE half, `/run/tego/machine-probe-<bpf_hash>-<sha-256 of its key>.json`, written by a fresh full probe that vouches for
  the machine rows (a root run's probe, or a root `tego doctor` / `tego machine check`), read by any asker whose key is equal.
  Fields: `key` (the machine projection of the asker's key, below), `nonce` (128 random bits, made with each new answer),
  `writer` (command, uid, pid, wall time and CLOCK_BOOTTIME: for `tego doctor`'s one line, never authority), `hooks` (D7's tier-2
  rows that are not cgroup programs: the 21 tracing and tracepoint rows, in order), `plane` and `plane_rows` (the decision
  plane's mode probe, nil where it faulted), `btf` (D2, only when it passed) and `kernel_funcs`. The plane's known answers are kept
  beside it under the same projection of the key.
- The PROCESS half, `/run/tego/process-probe-<bpf_hash>-<sha-256 of the asker's privilege>-<sha-256 of the binary digest>.json`.
  Fields: `key` (the asker's whole key), `machine` (the nonce of the machine half it completes), `hooks` (D7's 16 cgroup rows,
  loaded and attached by this asker in a scratch cgroup under its uid's subtree), `fanotify` and `fanotify_state` (D8) and `proof`.
  `proof` is the load proof: one tiny load of each program type the build uses that the cgroup rows do not already cover (fentry,
  fexit, a BTF tracepoint, a syscall tracepoint, and the LSM and fmod_ret types of each plane mode that passed) and one creation
  of each plain map type (hash, array, LRU hash, per-CPU array, ring buffer), never attached, so it costs about a millisecond each
  and leaves no link to close. A proof that did not hold is no answer: the run probes in full.

A run reads both. A hit is the machine half and a process half that names its nonce, merged in `tierHooks` order, whose combined
rows must pass `vouches` as a whole entry always did, and whose D7 verdict is `programsVerdict` over the merged rows, the same
function a full probe applies to the same rows. A machine half with no process half for this asker (a new cgroup, another uid, a
confined label) leaves the asker to probe its own place alone: the cgroup rows, the proof and D8, and it keeps its own process half.
No machine half is today's full probe, which keeps both. The coordination on a concurrent miss follows: the full probe takes the
flight on the machine key, a process-half probe the flight on the asker's whole key.

**What the key holds, and what checks each field.** The machine half is read only when every row of this table is equal for the
asker. The asker recomputes its own key on every run (`machineRunCacheKey`), the half's file is named by the hash of the key the
asker computed, and the file's own `key` must be deep-equal to it (`loadMachine`); a field that cannot be read leaves no key and no
cache (the run probes in full). Process fields stay in the process half's key.

| Dependency | Why the answer depends on it | Where it is read (`internal/doctor`) | Where it is compared |
|---|---|---|---|
| format version | a half of another build's shape | `runcache.go:242` (`runCacheVersion`) | name and `loadMachine`, `machinecache.go:292` |
| boot | a reboot is a new machine | `runcache.go:247` | same |
| kernel release | another kernel | D1, `runcache.go:242` | same |
| active LSM list | fixed at boot; decides bpflsm and the plane's LSM mode | `runcache.go:254` | same |
| lockdown mode | changes at runtime; changes which programs load | `runcache.go:257` | same |
| build (the BPF objects' hash) | names the programs D7 loaded | `runcache.go:267` | same, and the file name |
| binary content (sha-256) | another tego judges with other code, a copy of the same bytes judges as the same | `binarydigest.go:67`, `runcache.go:288` | same |
| `vm.memfd_noexec` | at 2 the plane probe cannot make its exec memfd | `runcache.go:263` | same |
| preemption mode and a test build's waiver | fmod_ret mode's precondition, root can change it without a reboot; read again on every hit | `runcache.go:271`, `forrun.go:396` (`planePreemptCurrent`) | same, and each hit |
| `net.core.bpf_jit_enable`, `bpf_jit_harden` | kfunc calls and `bpf_loop` need the JIT; root can change both | `runcache.go:277` | same |
| `kernel.ftrace_enabled` | trampolines attach through ftrace; root can turn it off | `runcache.go:277` | same |
| livepatches (name, enabled, transition) | a patch on a `security_` function shares the site the trampolines attach to | `runcache.go:285` (`readLivepatches`) | same |
| user namespace | bpf(2)'s capabilities count in the initial one only | `runcache.go:291` (`ownPrivilege`), `machinecache.go:64` | the key (`runCacheKey.machine`, `machinecache.go:97`) |
| mount namespace | which tracefs, debugfs and fixture file system the rows and the plane probe saw | same | same |
| cgroup namespace | which cgroupfs the probes saw | same | same |
| effective capabilities, the kernel's full set | the verifier reads CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN and CAP_SYS_ADMIN | same, `machinecache.go:57` and `:75` | the gate (`machineQualifies`) and the key |
| no seccomp filter | what a filter refuses cannot be read back | `runcache.go:371` (`errUnderSeccomp`) | no key at all |
| proven initial PID namespace and euid 0 in the initial user namespace | root's state is read through them | `forrun.go:292` | no cache at all |
| this run's `bpf.plane` | the half is read under the machine's pin | `forrun.go:396` (`PlaneState.answers`) | each hit |
| the half's own rows | each row loaded and attached, an optional row absent only where the kernel predates it | `machinecache.go:216` (`rowsVouch`) | each read, and each write |
| the asker's LSM labels, its cgroup, its uid | what the asker may load, memory charged to its cgroup, what its uid's subtree holds | `runcache.go:354` (`readProcessPrivilege`) | the process half's key |
| the asker may load each program type; its cgroup rows attach in its uid's subtree; D8 | the asker's place | `loadproof.go:93`, `forrun.go:462`, D7 and D8 | the process half, and `proofHolds` (`loadproof.go:125`) |

What the table does not hold, and why it does not: kernel modules (a module cannot add an LSM or remove a trampoline except through
ftrace or livepatch, and loading one needs root; modules autoload all day, so a key that held them would never be read); other tools'
BPF programs, a Landlock domain, the asker's resource limits and its memory cgroup's room. These are the residuals an entry always
had (`runcache.go` header): each can only make Prepare's own real loads fail, which is exit 125 before `run_start`, never a run at a
lower tier. The asker's own cgroup used to be in the key as a cautious extra for two of them; it now belongs to the process half only,
and the memory residual is stated like the resource limits.

**Who may write and read.** Only root can plant or change an answer. `/run/tego` is root's, mode 0700, below `/run`; a user cannot
create, replace or rename anything in it. Each read goes through `readFile`, in this order: `openat(/, O_DIRECTORY|O_PATH)` then,
for each component, `openat(fd, name, O_DIRECTORY|O_NOFOLLOW|O_PATH)` and `fstat` (the last component `O_RDONLY`), refused unless root
owns it (the last: the cache's owner) and neither group nor others may write it, sticky or not; `openat(dir, name,
O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)`; `fstat` of the directory and of the file, refused unless the file is regular, root's,
mode without any group or other access, one link, no larger than 1 MiB and on the directory's own file system (a file mounted over the
name is another file system); a read of at most 1 MiB + 1 through that descriptor; a decode with unknown fields refused; the key
deep-equal; the nonce well formed; every vouch of the content. No later path lookup follows a check, so a name swapped after the open
changes nothing. A write is a temporary file made `O_EXCL|O_NOFOLLOW` with a name of its own (pid and a counter), 0600, and one
`renameat`, so a reader meets the old answer or the new one and two writers leave one whole answer. An answer a user plants,
whatever it says (a copy of a real one included), is refused: it is the wrong owner or mode, or is a link, or has a second link, or is
in a directory a user may write or own, or is another file system; the tests plant each one, and race a link against the real file.
The attack the cache must survive is a user's making a root-tier run skip a probe that would have failed; the user can neither
write the half nor make root read a file it did not make, so there is none.

**What invalidates it.** A change of any field above; a launch that fails after reading an answer (`Report.DiscardCache`, called by
`tego run`) drops BOTH halves, each only while it is still the file that was read, and every process half built on the dropped
machine half is out of use with it, because it names the old nonce; a fresh answer that does not vouch removes the half it would have
replaced; and /run is a tmpfs, so a reboot empties the cache. A file of an earlier build is never read (the format version is in the
key, and the key in the file name and the content) and is left for the next boot. A process half is written only when the run kept
the machine half it completes.

**What `tego doctor` does.** A root `tego doctor` and `tego machine check` write the machine half after probing every row, and
never read it: doctor's own probe stays a fresh probe. It writes only what it probed itself: D7's tracing rows (not the cgroup rows,
not capture's), the plane's rows and mode answers, and D2, and only when those rows pass; a failing row, a plane that did not run, a
process that does not qualify or a key that cannot be read keeps nothing and, for a failing row, removes what was kept. A later
root run reads it and probes its own place. Its output carries one line, `machine answer: kept 2m14s ago by tego run (uid 1000, pid
4242); ...`, as root.

**Measured, and not.** The cost of what a run still does in a new scope is not measured in this change: the 16 cgroup programs'
loads and attaches, D8 and the proof are `bpf(2)` and fanotify calls that need root, so only a guest can time them (the guest row's
`probe.process` phase). A unit benchmark (`machinecache_bench_test.go`) measured what does not need root, on a 16-thread laptop:
hashing the binary 42 ms for 13.7 MB (about 120 ms for a tego binary of 40 MB), read back from the memo 20 microseconds; both
halves read, validated and merged 0.6 ms; a fresh parse of the kernel's BTF 22 ms, which the process half no longer needs
(`needsKernelSpec`); the cgroup_net object's parse and the proof's specs 0.6 ms. The design's estimate of 0.2 to 0.8 s for the
process half is an estimate until a guest times it.

**Decided in the building, beyond the design.**

- The design kept the cgroup rows' load results in the machine half and re-attached them in the process half. The rows are one
  `testHookWith` call (load, attach, detach), so the process half recomputes the whole row; the machine half holds the tracing rows
  only, and nothing is claimed for a cgroup row that this asker did not load itself.
- The key gains `kernel.ftrace_enabled` beside the two JIT sysctls and the livepatches: a trampoline attaches through ftrace, and root
  can switch it off at runtime.
- A process half names the nonce of the machine half it completes, so a dropped machine half takes every process half built on it out
  of use. A half that completes a faulted plane answer keeps its nonce (the process halves stay valid).
- Every component of the path must be unwritable by group and others, sticky or not; the earlier build let a sticky ancestor through
  (/tmp's shape), which `/run/tego` never has.
- The digest is memoised on disk by device and inode, with the size, modification time and status-change time it was taken at
  (`bin-<dev>-<ino>.json`, read as an entry is read); an executable that is running cannot be written, so it is hashed once per
  process, and a rewrite by any user moves the status-change time, which a user cannot set.
- A failed proof, an unreadable half, a seccomp filter or a key that cannot be read are all the same outcome, the full probe, so no
  doubt has a failure direction other than the probe a run made before this note.
- A fresh probe that does not vouch drops the machine half only for a failure that is not the asker's place's (the rule below).

*Amendment after the security review (2026-11-27).* Six changes, each with a test that fails without it.

- **The key is read before and after the probe (F1).** A run files the machine half under the key it read at D1. A field that
  changes while the rows load or the plane fires (root sets `kernel.ftrace_enabled` to 1 and back) leaves an answer proven under
  another key. The run now reads the key again after D7, after the plane and before the write, and keeps nothing (no machine
  half, no process half) unless every reading equals the first; doctor reads it at D1, between its two probes and before its
  write, with the same rule. A change that is undone before the next reading cannot be seen by a reading, and is a residual.
- **No adopted plane answer is filed (F2).** `writeMachine` keeps no plane whose `Source` is a pinned build's: that answer was
  not proven by a firing test in this probe, and a pin can outlive the state it was proven in. The half then carries no plane, and
  every reader answers the plane itself (adopting again, or probing).
- **Which half a failure drops (F3).** The invoking user owns the desktop terminal's cgroup scope, `sudo` stays in it, and the
  user can lower its `memory.max`: a load then fails ENOMEM for that asker alone. The rule: a failure that the asker's own place
  explains (a failed load proof, or ENOMEM, EPERM or EACCES from a load or an attach) removes only the asker's process half and
  writes and removes nothing of the machine half; a failure of a row the machine half vouches for, for any other reason, removes
  both. At the probe, `writeMachine` keeps nothing and removes nothing when every row that failed names such an error
  (`placeExplains`); a failed proof leaves the half and its nonce, and the full probe that follows keeps only the asker's own
  half (a tracing row that failed for another reason in that probe still removes the half). At the launch,
  `Report.DiscardCacheAfter(err)` removes the process half for such an error and both halves for any other
  (`placeExplainedErr`). A whole entry, which is its asker's alone, goes either way. The two directions are tested at both places.
  A real ENOMEM of the machine that fails every asker's launch is then found by the next asker's Prepare, exit 125, once per
  asker, never as a run at a lower tier.
- **Words (F4).** Doctor's line says a root run of this binary with every capability in these namespaces skips the machine part of
  the kernel check on this boot. The asker still probes its cgroup rows, D8 and the proof.
- **No fixture fallback (F5d).** A root probe whose `/run/tego` cannot be made refuses (`makeFixtureDir`): its fixtures are never
  put under `$TMPDIR`, which survives `sudo -E`, because its answer may be kept for every asker.
- **A completing writer is named.** A machine half completed with a plane answered afresh names its completer as the writer.

*What neither half covers, and why each fails closed.* Prepare's own loads and attaches, and its fanotify group, run for every
run and fail with exit 125 before `run_start`; nothing below turns into a run at a tier its own loads did not pass.

| Not covered | Why it fails closed |
|---|---|
| Attach permission: `perf_event_open` for syscall tracepoints under a label that denies `perf_event`, `BPF_LINK_CREATE` or `RAW_TRACEPOINT_OPEN` under a BPF-LSM policy, pinning in bpffs. The proof loads and never attaches. | Prepare attaches the same programs; a refusal is exit 125. The exec-result tracepoints' missing link is tolerated by design (the supervisor then decides each exec). |
| Map types beyond the five plain ones (storage maps, maps of maps, program arrays). | Prepare creates them. |
| Reading `/sys/kernel/btf/vmlinux` under a label: D2 and the kernel's functions come from the machine half even when the proof fails. | Prepare's loads read it and fail the same way. |
| An SELinux mode switch or a policy or profile reload under an unchanged label (a kept process half is then stale). | The next Prepare is refused, and `DiscardCacheAfter` removes the process half. |
| Memory-cgroup room and resource limits, Landlock, other tools' BPF programs, module load and unload. | They can only make a load or an attach fail (an LSM or fmod_ret program ahead of Tego's returning non-zero refuses the call anyway). |
| Namespace identity over time: ids are nsfs inode numbers, which are reused after a namespace dies. The network namespace is in no key; `bpf_jit_*` read empty in a child network namespace and look like "kernel has none". | The facts the half carries are the kernel's, not a namespace's; the fixture directory is `/run/tego` in the mount namespace the key names. Both fail closed. |
| `InitialUserNamespace` is a test of an identity uid map, not of the initial namespace's inode. | The user-namespace id is in the key, and a process in a child namespace has no `CAP_BPF` in the initial one, so it cannot write a half that vouches. |
