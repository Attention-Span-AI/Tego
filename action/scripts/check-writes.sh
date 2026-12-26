#!/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
export PATH=/usr/bin:/bin
unset BASH_ENV ENV PROMPT_COMMAND CDPATH GLOBIGNORE
if [ "${1:-}" = --tego-ci-clean ]; then
  shift
else
  exec /usr/bin/python3 -I "$(/usr/bin/dirname "$0")/environment.py" "$0" "$@"
fi


# Shared checker: canonical paths, hardlink aliases and child regrants.
set -euo pipefail
/usr/bin/python3 -I "$(/usr/bin/dirname "$0")/policy.py" writes "$@"
