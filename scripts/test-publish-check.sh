#!/usr/bin/env bash
# At a single unpublished version, core must see the second fdguard tarball.
# Run the actual package verifier. Stub only the crates.io lookup so the test
# also runs offline with an empty Cargo home.
set -euo pipefail
cd "$(dirname "$0")/.."
justfile=$PWD/justfile
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd)
export CARGO_NET_OFFLINE=true CARGO_TERM_COLOR=never
REAL_CARGO=$(command -v cargo)
export REAL_CARGO
mkdir -p "$tmp/bin"
cat > "$tmp/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
if [[ $1 == publish ]]; then
    [[ " $* " == *" --dry-run "* ]] || exit 2
    echo 'no matching package named agent-bridle-fdguard' >&2
    exit 101
fi
exec "${REAL_CARGO:?}" "$@"
CARGO
chmod +x "$tmp/bin/cargo"
export PATH="$tmp/bin:$PATH"

if (( $# == 0 )); then set -- env config split; fi
for layout in "$@"; do
    fixture=$(mktemp -d "$tmp/fixture.XXXXXXXXXX")
    cd "$fixture"
    mkdir -p .cargo {core,fdguard}/src
    cp "$justfile" justfile
    export CARGO_HOME="$PWD/cargo home"
    unset CARGO_BUILD_TARGET_DIR CARGO_TARGET_DIR CARGO_BUILD_BUILD_DIR
    case "$layout" in
        env) export CARGO_TARGET_DIR="$PWD/caller target" ;;
        config) printf '[build]\ntarget-dir = "caller target"\n' > .cargo/config.toml ;;
        split)
            export CARGO_BUILD_TARGET_DIR="$PWD/caller target"
            printf '[build]\nbuild-dir = "caller build"\n' > .cargo/config.toml ;;
        *) echo "unknown target layout: $layout" >&2; exit 2 ;;
    esac
    cat > Cargo.toml <<'TOML'
[workspace]
members = ["core", "fdguard"]
resolver = "2"
TOML
    for crate in core fdguard; do
        cat > "$crate/Cargo.toml" <<TOML
[package]
name = "agent-bridle-$crate"
version = "0.0.1"
edition = "2021"
description = "Package verification fixture"
license = "MIT"
TOML
    done
    cat >> core/Cargo.toml <<'TOML'
[dependencies]
agent-bridle-fdguard = { version = "=0.0.1", path = "../fdguard" }
TOML
    echo 'pub const REVISION: usize = 1;' > fdguard/src/lib.rs
    echo 'const _: () = assert!(agent_bridle_fdguard::REVISION == 1, "core requires revision 1");' > core/src/lib.rs
    cargo generate-lockfile

    # A different invocation may still be building from this extraction.
    other_source="$CARGO_HOME/registry/src/-other/agent-bridle-fdguard-0.0.1"
    mkdir -p "$other_source"
    echo original > "$other_source/marker"

    just publish-check > first.log 2>&1 || { cat first.log >&2; exit 1; }
    echo 'pub const REVISION: usize = 2;' > fdguard/src/lib.rs
    if just publish-check > second.log 2>&1; then
        cat second.log >&2
        echo "$layout: accepted incompatible fdguard at the same version" >&2
        exit 1
    fi
    if ! grep -Fq 'error[E0080]' second.log || ! grep -Fq 'core requires revision 1' second.log; then
        cat second.log >&2
        echo "$layout: expected core's revision check to fail" >&2
        exit 1
    fi
    if [[ ! -f "$other_source/marker" ]] || [[ $(cat "$other_source/marker") != original ]]; then
        echo "$layout: verification changed another registry's source" >&2
        exit 1
    fi
    if [[ -e 'caller target' || -e 'caller build' ]]; then
        echo "$layout: verification wrote into the caller's build directories" >&2
        exit 1
    fi
    echo "$layout: rejected incompatible fdguard and preserved shared state"
done
