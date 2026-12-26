# ADR 0013: run lifecycle — lock, signals, PDEATHSIG, orphan sweep, hashed pins, self re-exec

Status: accepted 2026-09-21.
Refined by ADR 0015 (who starts a component and from where). Amended by ADR 0020 (accepted and built 2026-09-29: the reaper).
Decision: liveness is `flock` on `runs/<id>/lock`; terminal signals are not re-sent, `SIGTERM`/`SIGHUP`/`SIGUSR*` are forwarded, `stop_grace` then `cgroup.kill`; the child stage sets `PR_SET_PDEATHSIG` after its last credential change and the parent sets `PR_SET_CHILD_SUBREAPER`; supervisor death leaves descendants fail-closed (`ENOSYS` on notified syscalls) until the sweep; `run`, `stop` and `gc` sweep orphans and write `run_end reason=orphaned`; pins live under `/sys/fs/bpf/tego/<bpf_hash>/` with a build lock under `/run/tego/`; the child stage execs `/proc/self/exe`.
Why: kernel-generated signals bypass Landlock scoping and reach the foreground group already; `commit_creds` clears `pdeath_signal`; closing a notify listener fails pending syscalls with `ENOSYS` (verified); bpffs holds no regular files; cilium/ebpf's map compatibility check does not see struct layout.
Consequence: no pid or state files; `status` shows `lost` for a free lock with no `run_end`; exit codes follow `docker run` and `timeout` (spec/identity).

*Amended 2026-12-25 (Ctrl-Z in every agent).* Two cases left a person without a working Ctrl-Z.

1. Codex and vim stop their whole process group (`kill(0, SIGTSTP)`), which holds `tego run`. Below Landlock ABI 6 the
   supervisor refused such a call whole. It now answers every kill of a process group itself: it sends the signal to the
   group's members in the run, as the kernel's scope lets it through to them from ABI 6.
   - The members come from the run's `cgroup.procs`, read until nobody is new. Each is held by a pidfd that is opened
     before its cgroup and group are read.
   - Whether the caller may signal a member is the kernel's rule (`kill(2)`), asked with the credentials of both: the
     supervisor's own right to send is another one.
   - The caller's own process comes last, and the answer waits until that signal can no longer end the caller's wait.
     Below Linux 5.19 every signal ends it and the kernel makes the call again, so there the answer goes first. It goes
     first as well when the caller is not in the group, as a shell that ends a job: the signal its children's end sends it
     could cross the answer.
   - Three things differ from the kernel's own delivery: the receiver sees the supervisor as the sender (`si_pid`, and
     `si_uid` 0 at the root tiers); where the answer goes first, `kill` returns a moment before the last member has its
     signal; and a rule of AppArmor or SELinux about signals is asked for the supervisor's label.
2. The launcher follows a stop, and it is also the process that delivers. So it holds back other group signals from the
   agent's stop until it has continued the agent. A stop of the agent's group that it received before it stopped itself is
   then answered and not sent, as `SIGCONT` takes earlier stops back. One that it received later is sent: `fg` continues
   the agent at the same moment, and the agent may stop again at once. Of its own process group everybody goes on, as at
   `fg`. Of any other group only the run's processes do: an agent can join another job of its shell.
3. A tier-2 launcher with a fanotify listener cannot stop, so an agent stopped by Ctrl-Z kept a terminal that took no
   key. The launcher continues it at once and says so. A `SIGSTOP` stays.

Rejected: a process group of its own for the agent (the terminal's keys would no longer reach both, and the shell's job
control would need a second level); sending to every member except the launcher (another command of the same shell line,
such as `| tee log`, is not the run's to stop).
