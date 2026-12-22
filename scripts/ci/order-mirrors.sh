#!/usr/bin/env bash
# Prints the mirrors it is given with the slow ones last. apt moves to the
# next mirror on an error, never because one is slow: at 70 kB/s the Azure
# mirror alone added 14 minutes to a run.
#
#   order-mirrors.sh <url>...
#
# Slow is under 1 MiB in 2 s, an error or a silence included.
set -euo pipefail

fast=()
slow=()
for uri in "$@"; do
  if got=$(curl -fsS -m 2 -r 0-1048575 -o /dev/null -w '%{size_download}' "${uri%/}/ls-lR.gz") &&
    [ "$got" -ge 1048576 ]; then
    fast+=("$uri")
  else
    echo "slow or failing, so tried last: $uri" >&2
    slow+=("$uri")
  fi
done
echo "${fast[@]}" "${slow[@]}"
