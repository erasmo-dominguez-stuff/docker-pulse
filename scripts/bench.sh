#!/usr/bin/env bash
# DockerPulse — stress / benchmark script
# Runs scan + heal against a list of images and prints a timing summary.
#
# Usage:
#   ./scripts/bench.sh                        # scan + heal, all images
#   ./scripts/bench.sh scan                   # scan only
#   ./scripts/bench.sh heal                   # heal only
#   IMAGES="alpine:3.19 redis:7" ./scripts/bench.sh scan
#
# Customize the IMAGES array below to add / remove targets.

set -euo pipefail

# ── Config — edit these freely ─────────────────────────────────────────────────

IMAGES=${IMAGES:-"
  python:3.8-slim
  nginx:latest
  node:18-alpine
  redis:7
  ubuntu:20.04
"}

SEVERITY=""          # e.g. "critical,high" — leave empty for all
FIX_ONLY=""          # set to "--fix-only" to filter unfixable CVEs
HEAL_FORMAT="plan"   # plan | dockerfile | commands

OP="${1:-both}"      # first argument: scan | heal | both

# ─────────────────────────────────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
DIM='\033[2m'
BOLD='\033[1m'
NC='\033[0m'

declare -a RESULTS=()   # "image|op|status|duration"
PASS=0
FAIL=0

log()  { echo -e "${DIM}$(date +%H:%M:%S)${NC}  $*"; }
ok()   { echo -e "  ${GREEN}✓${NC}  $*"; }
err()  { echo -e "  ${RED}✗${NC}  $*"; }
sep()  { echo -e "${DIM}────────────────────────────────────────────────────${NC}"; }

# ── Timer helper ──────────────────────────────────────────────────────────────

elapsed() {
  local start=$1
  local end
  end=$( python3 -c "import time; print(int(time.time()*1000))" )
  echo $(( end - start ))
}

ms_to_s() { python3 -c "print(f'{$1/1000:.2f}s')"; }

now_ms() { python3 -c "import time; print(int(time.time()*1000))"; }

# ── Single operation runner ───────────────────────────────────────────────────

run_op() {
  local image="$1" op="$2"
  local args=("$image")

  [[ -n "$SEVERITY" ]]   && args+=(--severity "$SEVERITY")
  [[ -n "$FIX_ONLY" ]]   && args+=("$FIX_ONLY")
  [[ "$op" == "heal" ]]  && args+=(--output "$HEAL_FORMAT")

  local t0
  t0=$(now_ms)

  if dockerpulse "$op" "${args[@]}" > /tmp/dp_out.txt 2>&1; then
    local dur
    dur=$(elapsed "$t0")
    ok "${CYAN}${image}${NC}  ${op}  $(ms_to_s "$dur")"
    RESULTS+=("${image}|${op}|ok|${dur}")
    (( PASS++ )) || true
  else
    local dur
    dur=$(elapsed "$t0")
    err "${CYAN}${image}${NC}  ${op}  $(ms_to_s "$dur")"
    echo -e "     ${DIM}$(head -3 /tmp/dp_out.txt)${NC}"
    RESULTS+=("${image}|${op}|fail|${dur}")
    (( FAIL++ )) || true
  fi
}

# ── Summary table ─────────────────────────────────────────────────────────────

print_summary() {
  echo
  sep
  printf "${BOLD}%-28s %-6s %-6s %s${NC}\n" "Image" "Op" "Status" "Time"
  sep
  for row in "${RESULTS[@]}"; do
    IFS='|' read -r img op status dur <<< "$row"
    local color="$GREEN"
    [[ "$status" == "fail" ]] && color="$RED"
    printf "${CYAN}%-28s${NC} %-6s ${color}%-6s${NC} %s\n" \
      "$img" "$op" "$status" "$(ms_to_s "$dur")"
  done
  sep

  local total_ms=0
  for row in "${RESULTS[@]}"; do
    IFS='|' read -r _ _ _ dur <<< "$row"
    (( total_ms += dur )) || true
  done

  echo
  echo -e "  ${GREEN}Passed${NC}  $PASS"
  echo -e "  ${RED}Failed${NC}  $FAIL"
  echo -e "  ${DIM}Total   $(ms_to_s "$total_ms")${NC}"
  echo
}

# ── Main ──────────────────────────────────────────────────────────────────────

echo
echo -e "${BOLD}DockerPulse Benchmark${NC}  (op=$OP)"
sep

for image in $IMAGES; do
  [[ -z "$image" ]] && continue
  log "→ $image"

  [[ "$OP" == "scan" || "$OP" == "both" ]] && run_op "$image" "scan"
  [[ "$OP" == "heal" || "$OP" == "both" ]] && run_op "$image" "heal"
done

print_summary

[[ $FAIL -eq 0 ]] && exit 0 || exit 1
