#!/usr/bin/env bash
# Assurance inventory gate (docs/security-assurance.md, moxml-rs#87).
# Fails if unsafe code appears in a new source file or grows beyond the
# audited per-file line counts.
set -euo pipefail

cd "$(dirname "$0")/.."

declare -A LIMITS=(
  ["src/formats/json.rs"]=7
  ["src/leptris_ffi.rs"]=10
  ["src/native_raw.rs"]=4
  ["src/document/leptris_engine.rs"]=3
  ["src/document/digest.rs"]=10
  ["src/cbor.rs"]=19
  ["src/relaxng.rs"]=15
  ["src/xslt.rs"]=38
  ["src/dtd.rs"]=13
  ["src/xpath.rs"]=70
  ["src/xsd.rs"]=28
  ["src/engine_registry.rs"]=1
  ["src/extension.rs"]=44
)

fail=0
while IFS= read -r file; do
  [ -z "$file" ] && continue
  if [[ -z "${LIMITS[$file]+x}" ]]; then
    echo "FAIL: unsafe code in non-allowlisted file: $file" >&2
    fail=1
    continue
  fi
  count=$(grep -c '\bunsafe\b' "$file" || true)
  limit=${LIMITS[$file]}
  if (( count > limit )); then
    echo "FAIL: $file has $count lines mentioning unsafe (audited limit $limit); update docs/security-assurance.md and the inventory deliberately" >&2
    fail=1
  fi
done < <(grep -rl --include='*.rs' '\bunsafe\b' src | sort)

if ! grep -q 'docs/security-assurance.md' README.md; then
  echo "FAIL: README.md must link docs/security-assurance.md" >&2
  fail=1
fi
if ! grep -q 'security-assurance.md' docs/security-testing.md; then
  echo "FAIL: docs/security-testing.md must link docs/security-assurance.md" >&2
  fail=1
fi

if (( fail )); then
  exit 1
fi
echo "Assurance inventory PASS: unsafe code stays within the audited FFI boundary."
