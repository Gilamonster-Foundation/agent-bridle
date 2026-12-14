#!/usr/bin/env bash
# Repeated package verification must discard same-version local copies before
# Cargo sees them. A crates.io extraction and unrelated build outputs survive.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export CARGO_HOME="$tmp/cargo home" CARGO_TARGET_DIR="$tmp/build target"
src="$CARGO_HOME/registry/src"
debug="$CARGO_TARGET_DIR/debug"
version=1.2.3-test.1

stale=(
    "$src"/-{abc,def}/agent-bridle-{fdguard,core}-"$version"
    "$debug/.fingerprint/agent-bridle-fdguard-abc"
    "$debug/deps/libagent_bridle_fdguard-abc.rlib"
    "$debug/deps/agent_bridle_fdguard-abc.d"
)
keep=(
    "$src"/index.crates.io-abc/agent-bridle-{fdguard,core}-"$version"
    "$src/-abc/agent-bridle-fdguard-1.2.2"
    "$src/-abc/unrelated-$version"
    "$debug/.fingerprint/agent-bridle-core-def"
    "$debug/deps/libagent_bridle_core-def.rlib"
)
mkdir -p "$tmp/bin" "$debug/deps"
for path in "${stale[@]}" "${keep[@]}"; do
    if [[ $path == "$debug/deps/"* ]]; then
        touch "$path"
    else
        mkdir -p "$path"
    fi
done

# The package stub checks at entry so cleanup after packaging fails the test.
printf '%s\n' "${stale[@]}" > "$CARGO_HOME/stale"
cat > "$tmp/bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -eu
case "$*" in
    "publish --dry-run --allow-dirty -p agent-bridle-core")
        echo "no matching package named agent-bridle-fdguard" >&2
        exit 1 ;;
    "pkgid -p agent-bridle-core")
        echo "path+file://$PWD/agent-bridle-core#1.2.3-test.1" ;;
    "package --allow-dirty --locked -p agent-bridle-fdguard -p agent-bridle-core")
        while IFS= read -r path; do
            if [[ -e $path ]]; then
                echo "stale copy reached cargo package: ${path##*/}" >&2
                exit 1
            fi
        done < "$CARGO_HOME/stale"
        touch "$CARGO_HOME/packaged" ;;
    *) echo "unexpected cargo invocation: $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$tmp/bin/cargo"
if ! PATH="$tmp/bin:$PATH" just publish-check > "$tmp/gate.log" 2>&1; then
    cat "$tmp/gate.log" >&2
    exit 1
fi
test -f "$CARGO_HOME/packaged"
for path in "${keep[@]}"; do
    [[ -e $path ]] || { echo "cleanup removed ${path##*/}" >&2; exit 1; }
done
echo "publish-check packaged fresh local copies and preserved unrelated caches"
