#!/bin/bash
set -euo pipefail
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
source "$root/scripts/build-common.sh"
test "$(uname -s)" = Darwin || { echo 'Build requires macOS.' >&2; exit 2; }
test "$(uname -m)" = arm64 || { echo 'Build requires Apple Silicon.' >&2; exit 2; }
test "$#" -le 1 || { echo "Usage: $0 [debug|release]" >&2; exit 2; }
configuration="${1:-debug}"
case "$configuration" in debug|release) ;; *) echo 'Choose debug or release.' >&2; exit 2 ;; esac
output="$(azki_dist_output)"
version="$(tr -d '\n\r' < "$root/VERSION")"
number="$(tr -d '\n\r' < "$root/BUILD_NUMBER")"
name="Atlas-Simulator-$version-build$number-$configuration"
azki_temporary_work
# Prepare the source archives before asking build-app.sh to publish the app.
python3 -B - "$root" "$azki_work" <<'PY'
import pathlib, runpy, sys
root, work = map(pathlib.Path, sys.argv[1:])
module = runpy.run_path(str(root / 'scripts/build-engine.py'))
module['build_engine'](work / 'engine-build', work / 'Engine', work / 'engine-sources.tar.gz')
PY
COPYFILE_DISABLE=1 /usr/bin/tar -czf "$azki_work/source.tar.gz" -C "$root" \
  --exclude '__pycache__' --exclude '*.pyc' --exclude '.DS_Store' \
  Package.swift VERSION BUILD_NUMBER LICENSE README.md README.en.md docs Assets Sources engine scripts .github .gitignore
# Stage both archives on the target volume before publishing the app, so that
# publishing the archives afterward needs only same-volume renames.
source_stage=
trap 'if [ -n "$source_stage" ]; then rm -rf -- "$source_stage"; fi; azki_cleanup_work' EXIT
stage_parent="$(dirname -- "$output")"
if [ ! -w "$stage_parent" ] || [ "$(/usr/bin/stat -f '%d' "$stage_parent")" != "$(/usr/bin/stat -f '%d' "$output")" ]; then
  stage_parent="$output"
fi
source_stage="$(mktemp -d "$stage_parent/.atlas-sources.XXXXXXXX")"
mv -- "$azki_work/engine-sources.tar.gz" "$source_stage/$name-engine-sources.tar.gz"
mv -- "$azki_work/source.tar.gz" "$source_stage/$name-source.tar.gz"
for item in "$source_stage"/*.tar.gz; do
  target="$output/${item##*/}"
  if [ -L "$target" ] || { [ -e "$target" ] && [ ! -f "$target" ]; }; then
    echo "Source archive output must be a regular file: $target" >&2
    exit 1
  fi
done
# Use build-app.sh's normal publication entry point for the final app. Its
# verified swap preserves the previous app if copying or signature checks fail.
AZKI_BUILD_CONFIGURATION="$configuration" "$root/scripts/build-app.sh" "$azki_work/Engine"
for item in "$source_stage"/*.tar.gz; do mv -f -- "$item" "$output/"; done
printf '\nApp: %s\n' "$output/Atlas Simulator.app"
