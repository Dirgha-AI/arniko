#!/usr/bin/env bash
set -euo pipefail

source ./lib.sh

TARGET="$1"

run_remote() {
  local host="$1"
  eval "ssh $host"
}

run_remote "$TARGET"
