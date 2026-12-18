#!/usr/bin/env bash
# check_version.sh — keep build.zig.zon and src/version.zig in sync.
#
# The Zig package manager reads the version from build.zig.zon; the library
# reports it from src/version.zig (`gmlib.version_string`). They must agree, and
# CHANGELOG.md must mention the version being released.
#
# Usage: scripts/check_version.sh [repo-root]
# Exit code: 0 if everything agrees, 1 otherwise.

set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"

zon_version="$(sed -n 's/^[[:space:]]*\.version = "\([^"]*\)".*/\1/p' build.zig.zon | head -1)"
if [[ -z "$zon_version" ]]; then
  echo "check_version: could not read .version from build.zig.zon" >&2
  exit 1
fi

major="$(sed -n 's/^[[:space:]]*\.major = \([0-9][0-9]*\),.*/\1/p' src/version.zig | head -1)"
minor="$(sed -n 's/^[[:space:]]*\.minor = \([0-9][0-9]*\),.*/\1/p' src/version.zig | head -1)"
patch="$(sed -n 's/^[[:space:]]*\.patch = \([0-9][0-9]*\),.*/\1/p' src/version.zig | head -1)"
pre="$(sed -n 's/^[[:space:]]*\.pre_release = "\([^"]*\)".*/\1/p' src/version.zig | head -1)"

if [[ -z "$major" || -z "$minor" || -z "$patch" ]]; then
  echo "check_version: could not read .major/.minor/.patch from src/version.zig" >&2
  exit 1
fi

code_version="${major}.${minor}.${patch}"
if [[ -n "$pre" ]]; then
  code_version="${code_version}-${pre}"
fi

status=0

if [[ "$zon_version" != "$code_version" ]]; then
  echo "check_version: build.zig.zon says '$zon_version' but src/version.zig says '$code_version'" >&2
  status=1
fi

# CHANGELOG.md must document the version being released.
if [[ ! -f CHANGELOG.md ]]; then
  echo "check_version: CHANGELOG.md is missing" >&2
  status=1
elif ! grep -q "^## \[${code_version}\]" CHANGELOG.md; then
  echo "check_version: CHANGELOG.md has no '## [${code_version}]' section" >&2
  status=1
fi

# A tagged release must not still be called a pre-release.
if [[ "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
  tag="${GITHUB_REF_NAME#v}"
  if [[ "$tag" != "$code_version" ]]; then
    echo "check_version: tag '$tag' does not match version '$code_version'" >&2
    status=1
  fi
  if [[ -n "$pre" ]]; then
    echo "check_version: tagged release '$tag' still has pre_release = '$pre'" >&2
    status=1
  fi
fi

if [[ "$status" -ne 0 ]]; then
  exit 1
fi

echo "check_version: OK ($code_version)"
