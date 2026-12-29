#!/usr/bin/env bash
# Core must compile against this invocation's packaged fdguard, including when
# a file-backed registry offers another compatible copy. No network is needed.
set -euo pipefail
TMPDIR=$(CDPATH='' cd -P -- "${TMPDIR:-/tmp}" >/dev/null && pwd -P)
export TMPDIR
repo=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." >/dev/null && pwd -P)
tmp=$(mktemp -d "$TMPDIR/bridle-publish-test.XXXXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
export CARGO_TERM_COLOR=never
# A wrapper daemon such as sccache started here would keep this TMPDIR after
# the test deletes it, and fail every later build on the host. Empty values
# override a wrapper from any Cargo config too.
export RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER=''

if (( $# == 0 )); then
    # The 0.8.0 preflight must include every public crate together, even a
    # new one, and leave tagging and uploads entirely to the release workflow.
    (
        bin="$tmp/commands"
        mkdir "$bin"
        cat > "$bin/command" <<'SH'
#!/usr/bin/env bash
set -eu
case "${0##*/} $1" in
    'git status') exit 0 ;;
    'just check'|'just publish-check') exit 0 ;;
    'cargo metadata')
        printf '{"packages":[{"name":"first","version":"0.8.0","publish":null},{"name":"private","version":"0.1.0","publish":[]},{"name":"added","version":"%s","publish":["crates-io"]}]}\n' "${ADDED_VERSION:-0.8.0}" ;;
    'cargo package') echo "$*" >> "$CALLS" ;;
    *) echo "unexpected command ${0##*/} $*" >&2; exit 1 ;;
esac
SH
        chmod +x "$bin/command"
        for name in git cargo just gh; do ln -s command "$bin/$name"; done
        export PATH="$bin:$PATH" CALLS="$tmp/packages"
        bash "$repo/scripts/release-v0.8.0.sh" </dev/null
        [[ $(cat "$CALLS") == 'package --locked -p first -p added' ]]
        if ADDED_VERSION=0.8.0-rc.11 bash "$repo/scripts/release-v0.8.0.sh" </dev/null 2>"$tmp/refusal"; then
            echo "accepted a mixed release" >&2
            exit 1
        fi
        grep -q 'Expected all public crates at 0.8.0' "$tmp/refusal"
        [[ $(wc -l < "$CALLS") -eq 1 ]]
    )

    # Invoke the public script from outside the checkout with a relative TMPDIR
    # and a compiler wrapper that must never run.
    mkdir "$tmp/caller temp"
    (cd "$tmp" && TMPDIR='caller temp' RUSTC_WRAPPER=false CDPATH=. bash "$repo/scripts/test-publish-check.sh" env)
    rmdir "$tmp/caller temp"
    set -- config split
fi

# Keep the production version operator when mapping the dependency to the tiny
# fixture. A change from exact to caret must exercise Cargo's real resolver.
requirement=$(sed -n 's/^agent-bridle-fdguard = { version = "\([^"]*\)".*/\1/p' "$repo/Cargo.toml")
[[ -n $requirement ]]
fixture_requirement=${requirement%%[0-9]*}0.1.1

for layout in "$@"; do
    fixture=$(mktemp -d "$tmp/fixture.XXXXXXXXXX")
    cd "$fixture"
    mkdir -p .cargo {core,fdguard}/src registry/index/ag/en 'recipe temp'
    cp "$repo/justfile" justfile
    export CARGO_HOME="$PWD/cargo home"
    unset CARGO_BUILD_TARGET_DIR CARGO_TARGET_DIR CARGO_BUILD_BUILD_DIR
    package_tmp="$PWD/recipe temp"
    case "$layout" in
        env)
            published=0.1.2
            export CARGO_TARGET_DIR="$PWD/caller target" ;;
        config)
            published=0.1.1
            printf '[build]\ntarget-dir = "caller target"\n' > .cargo/config.toml ;;
        split)
            package_tmp='recipe temp'
            published=''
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
version = "0.1.1"
edition = "2021"
description = "Package verification fixture"
license = "MIT"
TOML
    done
    echo 'pub const REVISION: usize = 1;' > fdguard/src/lib.rs
    touch core/src/lib.rs

    # Model three registry states: a newer compatible release, the workspace
    # release, or no release. Only the file-backed index and archive are read.
    if [[ -n $published ]]; then
        cp core/Cargo.toml core-local.toml
        printf '\n[dependencies]\nagent-bridle-fdguard = { version = "=%s", path = "../fdguard" }\n' \
            "$published" >> core/Cargo.toml
        cp fdguard/Cargo.toml fdguard-local.toml
        sed "s/^version = .*/version = \"$published\"/" fdguard-local.toml > fdguard/Cargo.toml
        if ! cargo package --workspace --offline --allow-dirty --target-dir "$PWD/seed-target" > seed.log 2>&1; then
            cat seed.log >&2
            exit 1
        fi
        mv fdguard-local.toml fdguard/Cargo.toml
        mv core-local.toml core/Cargo.toml
        seed="$PWD/seed-target/package/tmp-registry"
        cp "$seed/agent-bridle-fdguard-$published.crate" registry/
        cp "$seed/index/ag/en/agent-bridle-fdguard" registry/index/ag/en/
    fi
    # Cargo's file URL includes native drive letters and escapes path bytes.
    cargo generate-lockfile --offline
    fdguard_id=$(cargo pkgid --offline -p agent-bridle-fdguard)
    fixture_url=${fdguard_id%/fdguard#*}
    registry_url="${fixture_url#path+}/registry"
    printf '{"dl":"%s/{crate}-{version}.crate","api":"%s"}\n' "$registry_url" "$registry_url" > registry/index/config.json
    (
        cd ./registry/index
        while IFS= read -r var; do unset "$var"; done < <(git rev-parse --local-env-vars)
        git -c init.defaultBranch=fixture init -q
        git add .
        git -c core.hooksPath=/dev/null -c commit.gpgSign=false -c user.name=Fixture \
            -c user.email=user@example.com commit -qm fixture
    )
    cat >> .cargo/config.toml <<TOML
[registry]
default = "fixture"
[registries.fixture]
index = "$registry_url/index"
TOML
    cat >> core/Cargo.toml <<TOML
[dependencies]
agent-bridle-fdguard = { version = "$fixture_requirement", path = "../fdguard", registry = "fixture" }
TOML
    echo 'const _: () = assert!(agent_bridle_fdguard::REVISION == 1, "core requires revision 1");' > core/src/lib.rs
    export CARGO_NET_OFFLINE=false
    cargo generate-lockfile

    other_source="$CARGO_HOME/registry/src/-other/agent-bridle-fdguard-0.1.1"
    mkdir -p "$other_source"
    echo original > "$other_source/marker"

    # Both successful and failed verification must clean their own directory.
    if ! TMPDIR="$package_tmp" CDPATH=. just publish-check > first.log 2>&1; then
        cat first.log >&2
        exit 1
    fi
    echo 'pub const REVISION: usize = 2;' > fdguard/src/lib.rs
    if TMPDIR="$package_tmp" CDPATH=. just publish-check > second.log 2>&1; then
        cat second.log >&2
        echo "$layout: accepted incompatible fdguard at the same version" >&2
        exit 1
    fi
    if ! grep -Fq 'error[E0080]' second.log || ! grep -Fq 'core requires revision 1' second.log; then
        cat second.log >&2
        echo "$layout: expected core's revision check to fail" >&2
        exit 1
    fi
    rmdir 'recipe temp'
    if [[ ! -f "$other_source/marker" ]] || [[ $(cat "$other_source/marker") != original ]]; then
        echo "$layout: verification changed another registry's source" >&2
        exit 1
    fi
    if [[ -e 'caller target' || -e 'caller build' ]]; then
        echo "$layout: verification wrote into the caller's build directories" >&2
        exit 1
    fi
    echo "$layout: rejected incompatible fdguard (registry: ${published:-empty}) and preserved shared state"
done
