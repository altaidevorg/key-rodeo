#!/usr/bin/env bash
# Install explicitly selected, pinned optional scanner tools into a user-owned directory.
set -euo pipefail

prefix="${PQC_SHIELD_TOOLS_PREFIX:-$HOME/.local/share/pqc-shield-tools}"
mode="${1:---check}"
if (($# > 1)); then
    printf 'Usage: %s [--check|--install]\n' "$0" >&2
    exit 2
fi

check_tools() {
    local name
    for name in openssl ssh-keygen keytool qscan cryptoscan cbomkit-theia semgrep; do
        if command -v "$name" >/dev/null 2>&1; then
            printf '%-16s %s\n' "$name" "$(command -v "$name")"
        elif [[ -x "$prefix/bin/$name" ]]; then
            printf '%-16s %s (add bin to PATH)\n' "$name" "$prefix/bin/$name"
        else
            printf '%-16s %s\n' "$name" 'unavailable'
        fi
    done
    if [[ -d "$prefix/pqc-rules/rules" ]]; then
        printf 'Semgrep rules    %s\n' "$prefix/pqc-rules/rules"
    fi
}

if [[ "$mode" == "--check" ]]; then
    check_tools
    exit 0
fi
if [[ "$mode" != "--install" ]]; then
    printf 'Usage: %s [--check|--install]\n' "$0" >&2
    exit 2
fi

: "${PQC_QSCAN_VERSION:?Set PQC_QSCAN_VERSION to a reviewed exact npm version}"
: "${PQC_CRYPTOSCAN_VERSION:?Set PQC_CRYPTOSCAN_VERSION to a reviewed Go tag}"
: "${PQC_THEIA_VERSION:?Set PQC_THEIA_VERSION to a reviewed Go tag}"
: "${PQC_SEMGREP_VERSION:?Set PQC_SEMGREP_VERSION to a reviewed exact version}"
: "${PQC_SEMGREP_RULES_COMMIT:?Set PQC_SEMGREP_RULES_COMMIT to a reviewed full Git SHA}"
version='^[v]?[0-9]+\.[0-9]+\.[0-9]+([.-][[:alnum:].-]+)?$'
for pin in "$PQC_QSCAN_VERSION" "$PQC_CRYPTOSCAN_VERSION" "$PQC_THEIA_VERSION" "$PQC_SEMGREP_VERSION"; do
    if [[ ! "$pin" =~ $version ]]; then
        printf 'Versions must use exact release pins.\n' >&2
        exit 2
    fi
done
if [[ ! "$PQC_SEMGREP_RULES_COMMIT" =~ ^[0-9a-f]{40}$ ]] ||
        [[ "$PQC_CRYPTOSCAN_VERSION" != v* || "$PQC_THEIA_VERSION" != v* ]] ||
        [[ "$prefix" != /* ]]; then
    printf 'Use Go tags starting with v, a full rule commit SHA, and an absolute prefix.\n' >&2
    exit 2
fi
for binary in npm go git python3; do
    command -v "$binary" >/dev/null || { printf 'Missing prerequisite: %s\n' "$binary" >&2; exit 1; }
done
if [[ -e "$prefix/pqc-rules" || -e "$prefix/semgrep-venv" ]]; then
    printf 'Use a fresh prefix for a new pinned installation: %s\n' "$prefix" >&2
    exit 1
fi

mkdir -p "$prefix/bin"
npm install --ignore-scripts --no-audit --no-fund --global --prefix "$prefix" \
    "@quantakrypto/qscan@$PQC_QSCAN_VERSION"
GOBIN="$prefix/bin" go install "github.com/csnp/cryptoscan/cmd/cryptoscan@$PQC_CRYPTOSCAN_VERSION"
GOBIN="$prefix/bin" go install "github.com/cbomkit/cbomkit-theia@$PQC_THEIA_VERSION"
python3 -m venv "$prefix/semgrep-venv"
"$prefix/semgrep-venv/bin/python" -m pip install "semgrep==$PQC_SEMGREP_VERSION"
ln -s "$prefix/semgrep-venv/bin/semgrep" "$prefix/bin/semgrep"
git init -q "$prefix/pqc-rules"
git -C "$prefix/pqc-rules" fetch --depth 1 \
    https://github.com/digicatapult/pqc-rules.git "$PQC_SEMGREP_RULES_COMMIT"
git -C "$prefix/pqc-rules" checkout --detach FETCH_HEAD
test "$(git -C "$prefix/pqc-rules" rev-parse HEAD)" = "$PQC_SEMGREP_RULES_COMMIT"
test -d "$prefix/pqc-rules/rules"
printf 'Add %s/bin to PATH. Use %s/pqc-rules/rules as the local Semgrep configuration.\n' \
    "$prefix" "$prefix"
check_tools
