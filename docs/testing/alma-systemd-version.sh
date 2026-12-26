#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Owed in a guest. AlmaLinux 9.8 does not put systemd on PATH.
set -eu
systemd_version=$(/usr/lib/systemd/systemd --version)
printf '%s\n' "$systemd_version" | sed -n '1p'
