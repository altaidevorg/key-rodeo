#!/usr/bin/env bash
set -euo pipefail

reports="$(mktemp -d "$RUNNER_TEMP/key-rodeo.XXXXXX")"
python3 -B "$KEY_RODEO_ROOT/key-rodeo" scan --target "$KEY_RODEO_TARGET" \
  --output-dir "$reports" --profile "$KEY_RODEO_PROFILE" --engines builtin
baseline=()
if [[ -n "$KEY_RODEO_BASELINE" ]]; then
  baseline+=(--baseline "$KEY_RODEO_BASELINE")
fi
gate_status=0
python3 -B "$KEY_RODEO_ROOT/key-rodeo" score --target "$KEY_RODEO_TARGET" \
  --output-dir "$reports" --sarif --gate "${baseline[@]}" || gate_status=$?
if [[ ! -f "$reports/state.json" || ! -f "$reports/results.sarif" ]]; then
  echo "Key Rodeo did not produce the expected reports." >&2
  exit 1
fi
python3 -B "$KEY_RODEO_ROOT/key-rodeo" report --target "$KEY_RODEO_TARGET" \
  --output-dir "$reports" --markdown-out "$reports/comparison.md" "${baseline[@]}" >/dev/null
cat "$reports/comparison.md" >> "$GITHUB_STEP_SUMMARY"
{
  printf 'reports-dir=%s\n' "$reports"
  printf 'sarif-file=%s/results.sarif\n' "$reports"
  printf 'cbom-file=%s/cbom.json\n' "$reports"
  printf 'poam-file=%s/POAM.md\n' "$reports"
  printf 'comparison-file=%s/comparison.md\n' "$reports"
  printf 'gate-exit-code=%s\n' "$gate_status"
} >> "$GITHUB_OUTPUT"
