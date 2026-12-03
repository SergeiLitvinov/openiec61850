#!/usr/bin/env bash
set -euo pipefail

failed=0
mode=${1:-test}
case "$mode" in
  test) cargo_command=(test --locked --workspace --no-fail-fast) ;;
  msrv) cargo_command=(check --locked --lib) ;;
  *) printf 'Unknown workspace profile mode: %s\n' "$mode" >&2; exit 2 ;;
esac
summary=${GITHUB_STEP_SUMMARY:-}
if [[ -n "$summary" ]]; then
  commit=$(git rev-parse HEAD)
  compiler=$(rustc --version --verbose)
  cargo_version=$(cargo --version)
  {
    printf '### Workspace profiles (%s)\n\n' "$mode"
    printf 'Commit `%s`, run `%s`, attempt `%s` on %s %s.\n\n' \
      "$commit" "${GITHUB_RUN_ID:?}" "${GITHUB_RUN_ATTEMPT:?}" \
      "${RUNNER_OS:?}" "${RUNNER_ARCH:?}"
    printf '```text\n%s\n%s\n```\n\n' "$compiler" "$cargo_version"
    printf '| Profile | Exit status |\n| --- | ---: |\n'
  } >> "$summary"
fi

run_profile() {
  local profile=$1 status=0
  shift
  printf '\nWorkspace profile: %s\n' "$profile"
  cargo "${cargo_command[@]}" "$@" || status=$?
  printf 'Workspace profile %s exit=%s\n' "$profile" "$status"
  if [[ -n "$summary" ]]; then
    printf '| %s | %s |\n' "$profile" "$status" >> "$summary"
  fi
  if (( status != 0 )); then
    failed=1
  fi
}

if [[ "$mode" == msrv ]]; then
  run_profile default --workspace
  # Bundled SQLite through rusqlite 0.41 requires Rust 1.89.
  host=$(rustc -vV | sed -n 's/^host: //p')
  RUSTUP_TOOLCHAIN="1.89.0-$host" run_profile all-features --workspace --all-features
  run_profile no-default-features --workspace --no-default-features
  # A separate Cargo invocation prevents feature unification between roots.
  for crate in ber acse mms osi presentation ethernet platform security sntp r-session server scl ffi; do
    run_profile "isolated-$crate" --no-default-features -p "openiec61850-$crate"
  done
  run_profile isolated-scl-nsd --no-default-features --features nsd -p openiec61850-scl
  run_profile isolated-ffi-caller --no-default-features \
    --features caller-goose,caller-server,caller-r-session -p openiec61850-ffi
else
  run_profile default --all-targets
  run_profile all-features --all-targets --all-features
  run_profile no-default-features --all-targets --no-default-features
  run_profile doctests --all-features --doc
fi
exit "$failed"
