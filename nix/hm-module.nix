# SPDX-License-Identifier: AGPL-3.0-only
#
# home-manager module for Tego: for one user, with no root. The two programs in the user's profile, the user's contracts as
# real files, the dashboard and the always-on agent as user units.
#
# Contracts are COPIED into ~/.config/tego/agents at activation, not linked: Tego refuses a contract that is a symbolic
# link (a link into the Nix store is one) or has more than one name, because a contract is the user's own file and a
# link could be pointed elsewhere. The copy is owned by the user, mode 0600, one name. home-manager's own `home.file`
# and `xdg.configFile` make links, so they must not be used for these files.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.tego;
  tegoBin = "${cfg.package}/bin/tego";
  registry = "${config.xdg.configHome}/tego/agents";
  stateFile = "${config.xdg.stateHome}/tego-nix/contracts";

  agentPath = lib.concatStringsSep ":" [
    "%h/.local/bin"
    "/run/wrappers/bin"
    "%h/.nix-profile/bin"
    "/etc/profiles/per-user/%u/bin"
    "/run/current-system/sw/bin"
  ];

  contractFiles = lib.mapAttrs (
    name: text: pkgs.writeText "tego-contract-${name}.yaml" text
  ) cfg.contracts;
in
{
  options.programs.tego = {
    enable = lib.mkEnableOption "Tego, rules for programs and AI agents enforced by the Linux kernel";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.tego;
      defaultText = lib.literalExpression "pkgs.tego";
      description = "The Tego package: `tego` and `tego-control` in one `bin` folder, built together (the flake's package is).";
    };

    contracts = lib.mkOption {
      type = lib.types.attrsOf lib.types.lines;
      default = { };
      example = lib.literalExpression ''
        {
          retriever = '''
            version: 0
            name: retriever
            command: ["python3", "retrieve.py"]
            fs: { write: ["./work/"] }
            net: { allow: ["api.example.com:443"], dns: { mode: "off" } }
          ''';
        }
      '';
      description = ''
        Contracts, by agent name, copied to `~/.config/tego/agents/<name>.yaml` at activation as the user's own files
        (mode 0600, one name, never a link). The `name:` in the text must be the attribute's name. A contract that is
        removed here is removed from the folder at the next activation, but only if this module put it there and the
        file is still the one it wrote: a contract you wrote or changed by hand stays.
      '';
    };

    dashboard = {
      enable = lib.mkEnableOption "the dashboard as a user unit (tego-dashboard.service), started at login";

      address = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8484";
        description = "The address the dashboard listens on. Keep it on the loopback.";
      };
    };

    agents = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "retriever" ];
      description = ''
        Agents that run all the time: each name becomes `tego-agent@<name>.service`, started at login (and at boot when
        linger is on: `sudo loginctl enable-linger <user>`, or `users.users.<name>.linger = true` in the NixOS
        configuration) and started again after every home-manager switch that changes the package. Each needs a
        contract of that name in `contracts` or in the registry.
      '';
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      { home.packages = [ cfg.package ]; }

      {
        # Always present, so that dropping the last contract also removes its file.
        home.activation.tegoContracts = lib.hm.dag.entryBetween [ "reloadSystemd" ] [ "writeBoundary" ] ''
          registry=${lib.escapeShellArg registry}
          state=${lib.escapeShellArg stateFile}
          run mkdir -p -m 700 "$registry" "$(dirname "$state")"
          # Drop what an earlier generation put there and this one no longer lists, if it is still what was put there.
          if [ -f "$state" ]; then
            while read -r sum name; do
              [ -n "$name" ] || continue
              case " ${lib.concatStringsSep " " (lib.attrNames cfg.contracts)} " in *" $name "*) continue ;; esac
              f="$registry/$name.yaml"
              if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(sha256sum < "$f" | cut -d' ' -f1)" = "$sum" ]; then
                run rm -f "$f"
              fi
            done < "$state"
          fi
          new=$(mktemp)
          ${lib.concatStringsSep "\n" (
            lib.mapAttrsToList (name: file: ''
              f="$registry/${name}.yaml"
              # A real file of the user's: write beside it, then rename over it (one name, never a link).
              run install -m 600 ${file} "$f.tmp.$$"
              run mv -f "$f.tmp.$$" "$f"
              echo "$(sha256sum < "$f" | cut -d' ' -f1) ${name}" >> "$new"
            '') contractFiles
          )}
          run install -m 600 "$new" "$state"
          rm -f "$new"
        '';
      }

      (lib.mkIf cfg.dashboard.enable {
        systemd.user.services.tego-dashboard = {
          Unit.Description = "Tego dashboard";
          Service = {
            ExecStart = "${pkgs.writeShellScript "tego-dashboard" ''
              umask 077
              mkdir -p "$HOME/.tego"
              exec ${tegoBin} serve --addr ${lib.escapeShellArg cfg.dashboard.address} --ledger "$HOME/.tego/runs" \
                > "$HOME/.tego/dashboard.log" 2>&1
            ''}";
            Restart = "on-failure";
            RestartSec = "10s";
            # Exit status 125 is Tego refusing to start (the address is taken, the folder is not the user's): the same
            # start would fail the same way, so it is not retried every ten seconds. The reason is in
            # ~/.tego/dashboard.log; one line in the journal says where and which option.
            RestartPreventExitStatus = 125;
            ExecStopPost = "${pkgs.writeShellScript "tego-dashboard-failed" ''
              if [ "$SERVICE_RESULT" = exit-code ] && [ "$EXIT_STATUS" = 125 ]; then
                echo "tego-dashboard did not start: ${cfg.dashboard.address} may already be in use (another account's dashboard?); the reason is in ~/.tego/dashboard.log; set programs.tego.dashboard.address"
              fi
            ''}";
            StandardInput = "null";
          };
          Install.WantedBy = [ "default.target" ];
        };
      })

      (lib.mkIf (cfg.agents != [ ]) {
        systemd.user.services = lib.listToAttrs (
          map (
            name:
            lib.nameValuePair "tego-agent@${name}" {
              Unit = {
                Description = "Tego agent ${name}";
                StartLimitIntervalSec = "30min";
                StartLimitBurst = 12;
              };
              Service = {
                Type = "exec";
                Delegate = "yes";
                WorkingDirectory = "%h";
                ExecStart = "${tegoBin} run --service ${name}";
                Environment = [ "PATH=${agentPath}" ];
                StandardInput = "null";
                Restart = "on-failure";
                RestartSec = "10s";
                SuccessExitStatus = 143;
                RestartPreventExitStatus = "143 125";
                KillMode = "mixed";
                TimeoutStopSec = "40s";
              };
              Install.WantedBy = [ "default.target" ];
            }
          ) cfg.agents
        );
      })
    ]
  );
}
