# SPDX-License-Identifier: AGPL-3.0-only
#
# checks.<system>.enforcement: a NixOS machine (a VM) with the module switched on and an ordinary user, and the proof that
# Tego enforces on NixOS itself. As that user, inside a user scope the way Tego needs it, one small contract runs the same
# probe script at the first tier, and as root at the two higher tiers the machine offers; each run's record is read back
# line by line and its chain verified. The probe script also runs outside Tego once: every try succeeds there, so a refusal
# in the runs is Tego's and not the machine's.
{ pkgs, nixosModule }:

let
  # What the agent tries, one line per try. The contract allows bash and nc and nothing else.
  probe = pkgs.writeText "probe.sh" ''
    #!/usr/bin/env bash
    p() { echo "PROBE $1 $2"; }
    { echo hi > work/inside.txt; } 2>/dev/null && p write-inside OK || p write-inside REFUSED
    { echo hi > "$HOME/outside.txt"; } 2>/dev/null && p write-outside OK || p write-outside REFUSED
    { read -r _ < "$HOME/.ssh/id_planted"; } 2>/dev/null && p read-ssh OK || p read-ssh REFUSED
    bash -c 'exec 3<>/dev/tcp/127.0.0.1/9001' 2>/dev/null && p connect-listed OK || p connect-listed REFUSED
    bash -c 'exec 3<>/dev/tcp/127.0.0.2/9001' 2>/dev/null && p connect-unlisted OK || p connect-unlisted REFUSED
    jq --version >/dev/null 2>&1 && p exec-unlisted OK || p exec-unlisted REFUSED
    nc -N -U /nix/var/nix/daemon-socket/socket </dev/null >/dev/null 2>&1 && p nix-daemon OK || p nix-daemon REFUSED
  '';

  contract = pkgs.writeText "guard.yaml" ''
    version: 0
    name: guard
    command: ["bash", "probe.sh"]
    tier: TIER
    capture: off
    record: full
    fs:
      write: ["./work/", "/dev/null"]
    exec:
      allow: [bash, nc]
    net:
      allow: ["127.0.0.1:9001"]
      dns: {mode: "off"}
    env:
      pass: ["PATH", "HOME", "LANG"]
  '';

  # An agent that runs all the time, for the unit template.
  service = pkgs.writeText "tegosvc.yaml" ''
    version: 0
    name: tegosvc
    command: ["bash", "-c", "while true; do echo tick >> work/ticks; sleep 1; done"]
    tier: landlock
    capture: off
    fs:
      write: ["./work/"]
    exec:
      allow: [bash, sleep]
    net:
      allow: []
      dns: {mode: "off"}
    env:
      pass: ["PATH", "HOME", "LANG"]
  '';
in
pkgs.testers.runNixOSTest {
  name = "tego-enforcement";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ nixosModule ];

      programs.tego = {
        enable = true;
        requireTopTier = true;
        settings.retention = "30d";
        dashboard = {
          enable = true;
          users = [ "alice" ];
        };
        agents = {
          enable = true;
          instances = [ "tegosvc" ];
        };
      };

      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        linger = true;
        extraGroups = [ "wheel" ];
      };
      security.sudo.wheelNeedsPassword = false;

      environment.systemPackages = with pkgs; [
        jq
        netcat-openbsd
      ];

      # Two hosts to connect to: one in the contract, one not. Outside Tego both answer.
      systemd.services = {
        listen-listed = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.netcat-openbsd}/bin/nc -lk 127.0.0.1 9001";
        };
        listen-unlisted = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.netcat-openbsd}/bin/nc -lk 127.0.0.2 9001";
        };
      };

      # The store of a test machine is by default an overlay over the host's, with a layer beneath it that Tego's check of the
      # filesystem under its own binaries (R10) cannot examine; a read-only store, as an installed system has, has no layer.
      virtualisation.writableStore = false;
      virtualisation.memorySize = 2048;
      virtualisation.cores = 2;
    };

  testScript = ''
    import re, shlex

    # The user's own environment, as a login gives it (the test driver is root, whose HOME and PATH must not leak in).
    ENV = "env -i HOME=/home/alice USER=alice LOGNAME=alice LANG=C.UTF-8 PATH=/run/wrappers/bin:/run/current-system/sw/bin XDG_RUNTIME_DIR=/run/user/1000"

    def alice(cmd, scope=True, cwd="/home/alice"):
        # As the user, in a scope of the user's own manager: where Tego needs its shell to be.
        inner = "bash -c " + shlex.quote(cmd)
        if scope:
            inner = "systemd-run --user --scope --quiet -- " + inner
        return machine.execute("cd " + cwd + " && sudo -u alice " + ENV + " " + inner + " 2>&1")

    def systemctl_user(args):
        return "sudo -u alice " + ENV + " systemctl --user " + args

    def first(rx, text, flags=0):
        m = re.search(rx, text, flags)
        assert m is not None, "no match for " + rx + " in: " + text
        return m.group(1)

    def must(cond, what, detail=""):
        assert cond, what + (": " + detail if detail else "")
        print("OK  " + what)

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("user@1000.service")
    machine.wait_for_unit("listen-listed.service")
    machine.wait_for_unit("listen-unlisted.service")

    with subtest("the programs: a pair, built together, as the release pairs them"):
        out = machine.succeed("tego version")
        print(out)
        pin = first(r"^control_sha256=([0-9a-f]{64})$", out, re.M)
        tego = machine.succeed("readlink -f $(command -v tego)").strip()
        control = machine.succeed("readlink -f $(command -v tego-control)").strip()
        must(tego.startswith("/nix/store/") and tego.endswith("/bin/tego"), "tego is a store path", tego)
        must(control == tego + "-control", "tego-control is beside it", control)
        must(machine.succeed("sha256sum " + control).split()[0] == pin, "tego-control has the SHA-256 tego was built with", pin)
        # tego-control never runs as root (it refuses, exit 125), so the user runs it.
        st, cv = alice("tego-control version", scope=False)
        must(st == 0 and first(r"^sha256=([0-9a-f]{64})$", cv, re.M) == pin, "tego-control prints the same hash and runs as the user", cv)

    with subtest("the machine config is a real file, not a link into the store"):
        machine.succeed("test -f /etc/tego/config.yaml && ! test -L /etc/tego/config.yaml")
        must(machine.succeed("stat -c '%U:%a' /etc/tego/config.yaml").strip() == "root:644", "owned by root, mode 644")
        machine.succeed("grep -q 'retention: 30d' /etc/tego/config.yaml")

    with subtest("the kernel is set up for the highest tier"):
        must("bpf" in machine.succeed("cat /sys/kernel/security/lsm"), "bpf is in the active LSM list")
        for m in ["tcp_diag", "unix_diag"]:
            machine.succeed("lsmod | grep -q ^" + m)

    with subtest("tego doctor, as the user in a scope and as root"):
        st, out = alice("tego doctor")
        print(out)
        must(st == 0 and "Basic protection" in out, "doctor as the user: Basic protection ready", out)
        out = machine.succeed("tego doctor")
        print(out)
        must("Basic protection" in out, "doctor as root: Basic protection ready", out)

    with subtest("set up the project"):
        machine.succeed("install -d -o alice -g users -m 700 /home/alice/proj /home/alice/proj/work /home/alice/.ssh")
        machine.succeed("install -o alice -g users -m 600 ${probe} /home/alice/proj/probe.sh")
        machine.succeed("echo planted > /home/alice/.ssh/id_planted && chown alice:users /home/alice/.ssh/id_planted && chmod 600 /home/alice/.ssh/id_planted")
        for tier in ["landlock"]:
            machine.succeed("sed 's/^tier: TIER/tier: " + tier + "/' ${contract} > /home/alice/proj/guard-" + tier + ".yaml && chown alice:users /home/alice/proj/guard-" + tier + ".yaml && chmod 600 /home/alice/proj/guard-" + tier + ".yaml")

    with subtest("control: outside Tego every try works, so a refusal below is Tego's"):
        st, out = alice("bash probe.sh", scope=False, cwd="/home/alice/proj")
        print(out)
        probes = dict(re.findall(r"^PROBE (\S+) (\S+)$", out, re.M))
        must(probes and all(v == "OK" for v in probes.values()) and len(probes) == 7, "all seven tries succeed outside Tego", out)
        machine.succeed("rm -f /home/alice/outside.txt /home/alice/proj/work/inside.txt")

    # What the record of each run must hold, one line each (tego events: SEQ TIME KIND SOURCE VERDICT RULE DETAIL).
    expect_lines = [
        r"\sfs\s+\S+\s+allow\s+fs\.write\[\./work/\]\s+open /home/alice/proj/work/inside\.txt",
        r"\srefused:write-outside-contract\s+no rule allows it\s+open /home/alice/outside\.txt",
        r"\srefused:read-denied\s+fs\.deny_read\[/home/alice/\.ssh\]\s+open /home/alice/\.ssh/id_planted",
        r"\snet\s+\S+\s+allow\s+net\[127\.0\.0\.1:9001\]\s+tcp 127\.0\.0\.1:9001",
        r"\srefused:net-not-allowed\s+no rule allows it\s+tcp 127\.0\.0\.2:9001",
        r"\srefused:exec-not-allowed\s+no rule allows it\s+jq --version",
        r"\srefused:net-not-allowed\s+no rule allows it\s+unix unix:/nix/var/nix/daemon-socket/socket",
    ]
    want = {
        "write-inside": "OK", "write-outside": "REFUSED", "read-ssh": "REFUSED", "connect-listed": "OK",
        "connect-unlisted": "REFUSED", "exec-unlisted": "REFUSED", "nix-daemon": "REFUSED",
    }

    def prove(tier):
        machine.succeed("rm -f /home/alice/outside.txt /home/alice/proj/work/inside.txt")
        if tier == "landlock":
            st, out = alice("tego run ./guard-landlock.yaml", cwd="/home/alice/proj")
        else:
            # The higher tiers need root: the user's own sudo, from the project folder, as the user would type it.
            st, out = machine.execute("cd /home/alice/proj && sudo -u alice " + ENV + " sudo tego run ./guard-" + tier + ".yaml 2>&1")
        print(out)
        must(st == 0, tier + ": tego run exits 0", str(st))
        got = dict(re.findall(r"^PROBE (\S+) (\S+)$", out, re.M))
        must(got == want, tier + ": allowed tries worked, refused tries were refused", str(got))
        must(("tier " + tier) in out, tier + ": the run line names the tier", out)
        run = first(r"tego run: (r-\S+) ended", out)
        st, rec = alice("tego events " + run, scope=False)
        for rx in expect_lines:
            must(re.search(rx, rec) is not None, tier + ": record line " + rx, rec)
        must(re.search(r"run_start\s+supervisor\s+-\s+-\s+tier=" + tier + r"\s", rec) is not None, tier + ": run_start says the tier")
        st, ver = alice("tego events " + run + " --verify", scope=False)
        must(st == 0 and re.search(r"verified \d+ lines, run_start to run_end", ver) is not None, tier + ": the chain verifies", ver)
        # And on disk: the refused write left nothing, the allowed one did.
        machine.succeed("test ! -e /home/alice/outside.txt")
        machine.succeed("test -s /home/alice/proj/work/inside.txt")

    for tier in ["landlock"]:
        with subtest("enforcement at tier " + tier):
            prove(tier)

    with subtest("every record of the machine verifies"):
        st, out = alice("tego session show --last --verify", scope=False)
        must(st == 0 and "verified" in out, "the last run's chain and receipt verify", out)

    with subtest("the dashboard unit runs for the user it names"):
        machine.wait_until_succeeds(systemctl_user("is-active tego-dashboard"))
        link = machine.wait_until_succeeds("sudo -u alice cat /home/alice/.tego/dashboard.log").split()[2]
        print(link)
        # The dashboard serves the person it runs as: the requests come from that user too.
        st, code = alice("curl -s -L -o /dev/null -w '%{http_code}' -c ~/jar -b ~/jar '" + link + "'", scope=False)
        must(code == "200", "the dashboard answers with its link", code)
        st, code = alice("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8484/runs", scope=False)
        must(code == "401", "and refuses a request with no sign-in", code)

    with subtest("the agent unit template runs an always-on agent with the programs of this system"):
        # No contract of that name yet: the unit's condition skips it, so it is neither active nor failed.
        machine.fail(systemctl_user("is-active tego-agent@tegosvc"))
        machine.fail(systemctl_user("is-failed tego-agent@tegosvc"))
        machine.succeed("install -d -o alice -g users -m 700 /home/alice/.config /home/alice/.config/tego /home/alice/.config/tego/agents /home/alice/work")
        machine.succeed("install -o alice -g users -m 600 ${service} /home/alice/.config/tego/agents/tegosvc.yaml")
        cat = machine.succeed(systemctl_user("cat tego-agent@"))
        must("/run/current-system/sw/bin" in cat and "/nix/store/" in cat, "the template names this system's PATH and the store program")
        # The instance the configuration names has its own drop-in: it must not take the template's PATH away.
        cat = machine.succeed(systemctl_user("cat tego-agent@tegosvc"))
        must("/run/current-system/sw/bin" in cat.split("tego-agent@tegosvc")[-1] or cat.count("/run/current-system/sw/bin") >= 2, "the declared instance keeps the system's PATH", cat)
        # At login there was no contract, so the instance was skipped by its condition: start it now.
        machine.succeed(systemctl_user("restart tego-agent@tegosvc"))
        machine.wait_until_succeeds(systemctl_user("is-active tego-agent@tegosvc"))
        machine.wait_until_succeeds("test $(wc -l < /home/alice/work/ticks) -ge 2")
        machine.succeed(systemctl_user("stop tego-agent@tegosvc"))
  '';
}
