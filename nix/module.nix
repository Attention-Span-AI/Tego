# SPDX-License-Identifier: AGPL-3.0-only
#
# NixOS module for Tego: the two programs on every user's PATH, the machine config as a real file, a check that the
# kernel is set up, a per-user dashboard unit and an always-on agent unit.
#
# What it does not do: it does not turn on a protection by itself. Tego enforces what a contract says, and the rules
# are written by the people who run agents (contracts live in each user's own folder: `tego setup`, or the
# home-manager module). A NixOS system cannot write them for a user, because Tego refuses a contract that is not
# the user's own regular file.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.tego;
  yaml = pkgs.formats.yaml { };

  # What Tego needs from the system, taken from what `tego doctor` checks:
  #  - sock_diag for the connection lookups: the tcp_diag and unix_diag kernel modules (NixOS builds them as modules).
  # Landlock needs nothing from the module: the stock kernel has it.
  diagModules = [
    "tcp_diag"
    "unix_diag"
  ];

  # The PATH of the programs an agent starts: Tego looks every name in a contract up on the run's own PATH, and a unit's
  # default PATH holds no program on NixOS. Absent directories are harmless.
  agentPath = lib.concatStringsSep ":" [
    "%h/.local/bin"
    "/run/wrappers/bin"
    "%h/.nix-profile/bin"
    "/etc/profiles/per-user/%u/bin"
    "/run/current-system/sw/bin"
  ];

  tegoBin = "${cfg.package}/bin/tego";

  # What makes an agent unit start again: a new Tego package and, unless turned off, a new package set of the system.
  agentRestartTriggers = [ cfg.package ] ++ lib.optional cfg.agents.restartOnSystemChange config.system.path;
in
{
  options.programs.tego = {
    enable = lib.mkEnableOption "Tego, rules for programs and AI agents enforced by the Linux kernel";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.tego;
      defaultText = lib.literalExpression "pkgs.tego";
      description = ''
        The Tego package: `tego` and `tego-control` in one `bin` folder. Use the one the flake builds
        (`inputs.tego.packages.''${system}.default`, which the flake's module already sets) or `pkgs.tego` through
        the flake's overlay. Both programs must come from one build: `tego` runs the `tego-control` beside it only if
        its SHA-256 is the one `tego` was built with.
      '';
    };

    settings = lib.mkOption {
      type = yaml.type;
      default = { };
      example = lib.literalExpression ''
        {
          tier = "auto";
          retention = "30d";
          ledger_root = "/var/lib/tego/runs";
        }
      '';
      description = ''
        The machine config, written to `/etc/tego/config.yaml` when this is not empty (`version: 0` is added). The keys
        are those of the machine config (`tego compile` prints every effective value with the file and line it came
        from). The file is installed as a copy owned by root with mode 0644, never as a symbolic link into the Nix
        store: Tego reads a configuration file only when every folder on its path is closed to other writers, and the
        store, which any build user may write to, is not.
      '';
    };

    requireTopTier = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        For the releases that have tier "bpflsm"; this edition runs rules at tier "landlock", which does not need it.
        Fail the build of the system unless the kernel can be set up for that tier, with root: `bpf`
        must be in `security.lsm` (it is by default; a list that was replaced without it is the usual way to lose
        it). Turning this on also loads the `tcp_diag` and `unix_diag` kernel modules at boot, which Tego's connection
        lookups use. A kernel built without `CONFIG_BPF_LSM` or BTF cannot be checked here: `sudo tego doctor` says.
      '';
    };

    warmAtBoot = lib.mkEnableOption "the kernel check of a first root-tier run, done at boot, for the releases that have the root tiers (`tego machine warm`, as the system unit tego-warm.service)";

    dashboard = {
      enable = lib.mkEnableOption "the dashboard as a user unit (tego-dashboard.service), which the person starts with `systemctl --user start tego-dashboard`";

      users = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "alice" ];
        description = ''
          Users whose dashboard starts at their login and stays up (the unit is `wantedBy` their `default.target`).
          Every user has the unit; this list only decides who gets it started. A dashboard listens on one address
          and `dashboard.address` is one address for the machine, so the list may name one user: a second dashboard
          on the same address could not start. Another user who wants theirs starts it on an address of their own
          (`tego serve --addr 127.0.0.1:8485 --open`), or uses the home-manager module, whose address is per user.
        '';
      };

      address = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8484";
        description = "The address the dashboard listens on. Keep it on the loopback: the dashboard is for the person at this machine.";
      };
    };

    agents = {
      enable = lib.mkEnableOption "the always-on agent unit template `tego-agent@.service` (the instance name is the agent's name in the user's registry)";

      restartOnSystemChange = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Restart the agent units (`tego-agent@.service` and every instance) at a switch that changes the system's
          package set (`config.system.path`: what `environment.systemPackages` and the options that fill it put on
          every user's PATH), not only when the Tego package changes. A run keeps the programs it started with, so
          after a switch that changes a program a contract names (a new `python3`, say) a running agent cannot start
          the new one until it is started again; with this on, the switch does that for the agents of this module.
          The cost: every such switch stops each agent, which ends its run and starts a new one,
          even when the change had nothing to do with the agent. Turn it off to restart only for a new Tego package;
          then restart the agents yourself after a switch that changes their programs
          (`systemctl --user restart tego-agent@<name>`).
        '';
      };

      instances = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "retriever" ];
        description = ''
          Agent names started at every login of every user that has such an agent (`tego-agent@<name>`), and
          started again whenever the system changes. A user with no contract of that name in `~/.config/tego/agents`
          does not get the unit started at all: it shows as inactive, not failed. A user whose
          machine config puts the registry elsewhere adds a drop-in with `ConditionPathExists=` of their own.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        environment.systemPackages = [ cfg.package ];
      }

      (lib.mkIf (cfg.settings != { }) {
        # `mode` makes NixOS copy the file instead of linking it into the store (see the option's description).
        environment.etc."tego/config.yaml" = {
          source = yaml.generate "tego-config.yaml" ({ version = 0; } // cfg.settings);
          mode = "0644";
        };
      })

      (lib.mkIf cfg.requireTopTier {
        assertions = [
          {
            assertion = lib.elem "bpf" config.security.lsm;
            message = ''
              programs.tego.requireTopTier: "bpf" is not in security.lsm (${lib.concatStringsSep ", " config.security.lsm}).
              Tego's highest tier needs the BPF security module in the kernel's list: add it with
              security.lsm = lib.mkAfter [ "bpf" ];
            '';
          }
        ];
        boot.kernelModules = diagModules;
      })

      (lib.mkIf cfg.warmAtBoot {
        # The unit stays plain on purpose: the answer it keeps is filed under the capabilities and namespaces of the process
        # that kept it, so a sandboxing setting here (PrivateTmp, ProtectSystem, a capability or system-call filter) would
        # make an answer no other process reads. The program is the store's own, which only root can change. Type "simple"
        # keeps the boot from waiting for the check; a switch to a new package starts it again, and the new program, whose
        # content is part of the answer's key, keeps an answer of its own.
        systemd.services.tego-warm = {
          description = "Tego: the kernel check of a first root-tier run, done at boot";
          wantedBy = [ "multi-user.target" ];
          after = [
            "systemd-sysctl.service"
            "systemd-modules-load.service"
          ];
          serviceConfig = {
            Type = "simple";
            RemainAfterExit = true;
            ExecStart = "${tegoBin} machine warm";
            Nice = 10;
            IOSchedulingClass = "idle";
          };
        };
      })

      (lib.mkIf cfg.dashboard.enable {
        assertions = [
          {
            assertion = lib.length cfg.dashboard.users <= 1;
            message = ''
              programs.tego.dashboard.users names ${toString (lib.length cfg.dashboard.users)} users (${lib.concatStringsSep ", " cfg.dashboard.users}),
              but programs.tego.dashboard.address (${cfg.dashboard.address}) is one address for the machine: only the first
              dashboard could listen on it and the others would fail to start. List one user, and let each other user
              start their own on another address (tego serve --addr 127.0.0.1:8485 --open), or use the home-manager
              module (programs.tego.dashboard.address there is per user).
            '';
          }
        ];
        # The log is where Tego looks for the link of a running dashboard (~/.tego/dashboard.log, private to the user),
        # so `tego dashboard` and `tego setup` find this one and do not start a second.
        systemd.user.services.tego-dashboard = {
          description = "Tego dashboard";
          wantedBy = lib.mkIf (cfg.dashboard.users != [ ]) [ "default.target" ];
          unitConfig = lib.mkIf (cfg.dashboard.users != [ ]) {
            ConditionUser = "|" + lib.concatStringsSep "|" cfg.dashboard.users;
          };
          # The unit changes when the package or the address does, and the dashboard then starts again on the new
          # programs (a running one keeps the programs it started with).
          restartTriggers = [ cfg.package ];
          path = [ pkgs.coreutils ];
          script = ''
            umask 077
            mkdir -p "$HOME/.tego"
            exec ${tegoBin} serve --addr ${lib.escapeShellArg cfg.dashboard.address} --ledger "$HOME/.tego/runs" \
              > "$HOME/.tego/dashboard.log" 2>&1
          '';
          serviceConfig = {
            Restart = "on-failure";
            RestartSec = "10s";
            # Exit status 125 is Tego refusing to start (the address is taken, the folder is not the user's): the same
            # start would fail the same way, so it is not retried every ten seconds.
            RestartPreventExitStatus = 125;
            # The reason is in ~/.tego/dashboard.log; one line in the journal says where and which option.
            ExecStopPost = "${pkgs.writeShellScript "tego-dashboard-failed" ''
              if [ "$SERVICE_RESULT" = exit-code ] && [ "$EXIT_STATUS" = 125 ]; then
                echo "tego-dashboard did not start: ${cfg.dashboard.address} may already be in use (another user's dashboard?); the reason is in ~/.tego/dashboard.log; set programs.tego.dashboard.address, or list one user in programs.tego.dashboard.users"
              fi
            ''}";
            StandardInput = "null";
          };
        };
      })

      (lib.mkIf cfg.agents.enable {
        # The template is the shipped example (examples/systemd/tego-agent@.service) with the program from the store and
        # a PATH that holds the programs of a NixOS system.
        systemd.user.services."tego-agent@" = {
          description = "Tego agent %i";
          unitConfig = {
            StartLimitIntervalSec = "30min";
            StartLimitBurst = 12;
            # The unit is for every user, so it starts only for one who has a contract of this name in the user registry
            # (~/.config/tego/agents), the one place a run accepts: a contract inside ~/.tego is refused (R6a). A machine
            # config that moves the registry elsewhere needs a drop-in that replaces this.
            ConditionPathExists = "%h/.config/tego/agents/%i.yaml";
          };
          # A run keeps the programs it started with: after a switch to a new package the unit starts again.
          restartTriggers = agentRestartTriggers;
          environment.PATH = lib.mkForce agentPath;
          serviceConfig = {
            Type = "exec";
            Delegate = "yes";
            WorkingDirectory = "%h";
            ExecStart = "${tegoBin} run --service %i";
            StandardInput = "null";
            Restart = "on-failure";
            RestartSec = "10s";
            SuccessExitStatus = 143;
            RestartPreventExitStatus = "143 125";
            KillMode = "mixed";
            TimeoutStopSec = "40s";
          };
        };
      })

      (lib.mkIf (cfg.agents.enable && cfg.agents.instances != [ ]) {
        systemd.user.services = lib.listToAttrs (
          map (
            name:
            lib.nameValuePair "tego-agent@${name}" {
              overrideStrategy = "asDropin";
              wantedBy = [ "default.target" ];
              restartTriggers = agentRestartTriggers;
              # A drop-in carries the module system's default PATH (coreutils and a few more) and would replace the
              # template's: say the system's PATH again.
              environment.PATH = lib.mkForce agentPath;
            }
          ) cfg.agents.instances
        );
      })
    ]
  );
}
