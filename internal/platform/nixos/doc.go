// SPDX-License-Identifier: AGPL-3.0-only

// Package nixos says whether this machine is NixOS and holds the words of the fixes that change there. It decides
// nothing: a check that fails fails as it did, and what changes is the remedy a message prints, because "add it to
// /etc/modules-load.d", "Delegate= in /etc/systemd/system/user@.service.d/" and "edit the GRUB command line" name
// files that NixOS generates from the system configuration and cannot be written by hand, where the remedy is an option
// of that configuration (security.lsm, boot.kernelModules, boot.kernel.sysctl, systemd.services."user@").
//
// The answer rests on one positive fact: the ID of /etc/os-release is nixos. A file that cannot be read is not NixOS,
// so any other machine keeps every word it had. ID_LIKE is not read: no distribution says it is like NixOS.
//
// A program in the Nix store (InStore) is read-only and owned by a configuration: HowInstalled says which one put it on this
// machine (the system configuration, home-manager or nix profile), by which of their folders links to the very same file, so
// that tego update and tego uninstall give that install's own commands and never the installer's line or a `sudo rm` of store
// files. It only reads links and one manifest.
//
// Imports: standard library
// Must not import: internal/runtime, internal/doctor, internal/policy, internal/check
package nixos
