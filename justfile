# agent-bridle build recipes.
#
# PIPELINE PARITY: these recipes mirror .githooks/pre-push and
# .github/workflows/ci.yml. When editing the lint/format/test steps here,
# update the push hook AND the CI workflow to match (HOOK PARITY rule).

set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"]

# Default: list recipes.
default:
    @just --list

# Full local gate — fmt + clippy (zero warnings) + tests, across the feature
# matrix. This is what the pre-push hook and CI both run.
#
# Landlock kernel-enforcement proofs (agent-bridle#74): a local run may
# legitimately SKIP them when the kernel lacks Landlock. CI sets
# `BRIDLE_REQUIRE_LANDLOCK=1` (see .github/workflows/ci.yml) so the proofs
# hard-FAIL rather than silently no-op there — never a green build with the
# boundary unverified. Set it locally too if you want the same strictness.
#
# The macOS Seatbelt backend (agent-bridle#50) is the mirror image: on a Mac,
# `--all-features` builds it and `BRIDLE_REQUIRE_SEATBELT=1` makes its proofs
# hard-FAIL if `sandbox-exec` is missing (the `check-macos` CI job sets it). The
# `seatbelt_impl` module only compiles on macOS, so run `just check` on a Mac to
# exercise it.
check:
    bash scripts/test-publish-check.sh
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo clippy --workspace --all-targets --no-default-features -- -D warnings
    cargo test --workspace --all-features
    cargo test --workspace --no-default-features
    # The bare Brush worker protocol is a distinct feature cell: all-features
    # enables carried-coreutils and no-default omits Brush entirely.
    cargo test -p agent-bridle-tool-shell --no-default-features --features brush --test brush_real

# Tier-3 formal proof gate: build the Lean project (P0 authority algebra +
# P1 signed-object contracts + counterexample tests) and reject proof escapes
# (omitted modules / escape words) via `lake exe formalGate`. The `lake build`
# also elaborates AxiomAudit (F-233-06), which fails the build if any security
# theorem transitively depends on a postulate outside {propext, Quot.sound} —
# the semantic complement to formalGate's text scan. Skips gracefully if Lean
# (`lake`) is not installed, like cov-ci/py-test.
# HOOK PARITY: run by .githooks/pre-push and mirrored by .github/workflows/formal.yml.
check-formal:
    #!/usr/bin/env bash
    set -uo pipefail
    if ! command -v lake >/dev/null 2>&1 && [ ! -x "$HOME/.elan/bin/lake" ]; then
        echo "lake (Lean) not installed — skipping formal proof gate (install: see docs/TOOLCHAIN.md)"; exit 0
    fi
    LAKE="$(command -v lake || echo "$HOME/.elan/bin/lake")"
    set -e
    ( cd formal && "$LAKE" build && "$LAKE" exe formalGate )

# TLA+ authority-lifecycle gate + assurance-manifest validation. Model-checks
# formal/tla/AuthorityLifecycle.tla (T1..T7): the faithful cfg must hold []Inv and
# every bug cfg must yield a counterexample; then validates that every reference in
# formal/assurance/manifest.toml resolves. Skips gracefully if tla2tools is absent.
# The jar is CHECKSUM-PINNED (formal/tla/tla2tools-pin.txt) — security CI must not
# run unpinned formal tooling.
# HOOK PARITY: run by .githooks/pre-push and mirrored by the `tla` job in
# .github/workflows/formal.yml.
check-tla:
    #!/usr/bin/env bash
    set -uo pipefail
    JAR="${TLA2TOOLS_JAR:-$HOME/opt/tla2tools/tla2tools.jar}"
    if [ ! -f "$JAR" ]; then
        echo "tla2tools.jar not found — skipping TLA gate (see formal/tla/tla2tools-pin.txt)"; exit 0
    fi
    WANT="$(grep -oE 'sha256 = [0-9a-f]+' formal/tla/tla2tools-pin.txt | awk '{print $3}')"
    GOT="$(sha256sum "$JAR" | cut -d' ' -f1)"
    if [ "$WANT" != "$GOT" ]; then
        echo "tla2tools.jar checksum mismatch (want $WANT, got $GOT) — refusing unpinned tooling"; exit 1
    fi
    set -e
    ./formal/tla/run-authority-lifecycle.sh
    ./formal/tla/run-posix-authority.sh
    ./formal/assurance/validate.sh
    ./formal/assurance/validate_selftest.sh

# Tier-3 REFINEMENT gate (HEAVY — pulls the Aeneas Lean backend + mathlib).
# Proves the Charon/Aeneas-EXTRACTED Rust of agent-bridle-ceremony satisfies the
# Authority.lean laws (formal/refinement/). Deliberately NOT in the mandatory
# pre-push gate or CI (mathlib is too heavy for every push) — run it on a machine
# with the Charon/Aeneas toolchain. Skips gracefully if lake OR the Aeneas Lean
# backend is absent. See formal/refinement/README.md and docs/TOOLCHAIN.md §2.
check-refinement:
    #!/usr/bin/env bash
    set -uo pipefail
    if ! command -v lake >/dev/null 2>&1 && [ ! -x "$HOME/.elan/bin/lake" ]; then
        echo "lake (Lean) not installed — skipping refinement gate"; exit 0
    fi
    LAKE="$(command -v lake || echo "$HOME/.elan/bin/lake")"
    if [ ! -d "${AENEAS_LEAN_LIB:-$HOME/opt/aeneas/backends/lean}" ]; then
        echo "Aeneas Lean backend absent — skipping refinement gate (see docs/TOOLCHAIN.md §2)"; exit 0
    fi
    set -e
    ( cd formal/refinement && ./setup.sh && "$LAKE" build )

# Security-audit gate — the local mirror of .github/workflows/security-audit.yml
# (#350): the checks that keep secrets and internal/operational specifics out of
# this public repo. Fast (seconds), so the push hook runs it FIRST.
#
# The two bash linters always run — they need nothing but bash, so there is no
# skip path. `gitleaks` skips when the binary is absent, and says so loudly: a
# silent skip on a secret scan is exactly the fail-open this repo refuses
# elsewhere. The hook is a fast pre-flight; the workflow remains the
# authoritative gate, and it runs gitleaks unconditionally.
#
# HOOK PARITY: run by .githooks/pre-push, mirrored by the `security-audit` CI
# workflow and by .pre-commit-config.yaml. When editing any of the four, update
# the others.
check-security:
    #!/usr/bin/env bash
    set -euo pipefail
    echo ">>> internal-specifics linter"
    bash scripts/check-internal-specifics.sh
    echo ">>> docs-accuracy guard"
    bash scripts/check-docs-accuracy.sh
    if command -v gitleaks >/dev/null 2>&1; then
        echo ">>> gitleaks secret scan"
        # CI runs `gitleaks dir .` on a CLEAN CHECKOUT — tracked files only. A dev
        # tree also holds gitignored build output (`target/` is >1 GB), and
        # compiled dependency metadata embeds sample PEM blocks: scanning `.`
        # here reports ~17 findings in `libpkcs8`/`libhttpmock` .rmeta files that
        # CI never sees and that can never be committed. Scanning a throwaway
        # export of HEAD reproduces CI's input exactly instead of muting rules.
        export_dir="$(mktemp -d)"
        trap 'rm -rf "$export_dir"' EXIT
        git archive HEAD | tar -x -C "$export_dir"
        gitleaks dir "$export_dir" --config "$PWD/.gitleaks.toml" --redact --no-banner --verbose
    else
        echo "!! gitleaks NOT INSTALLED — secret scan SKIPPED LOCALLY."
        echo "!! CI still enforces it and will fail the push if it finds anything."
        echo "!! Install: https://github.com/gitleaks/gitleaks/releases (CI pins v8.30.1)"
    fi

# Windows AppContainer L3 backend checks — the local mirror of the `check-windows`
# job in .github/workflows/ci.yml (and nightly-windows.yml). The `appcontainer_impl`
# module and the `agent-bridle-aclaunch` launcher only compile on Windows, so this
# skips gracefully on a non-Windows host (like py-test/cov-ci). BRIDLE_REQUIRE_APPCONTAINER
# makes the fs/exec/net kernel proofs hard-FAIL if a container cannot be created,
# matching the CI job (#74 parity). The #408 NUL-device test also runs here with
# that boundary guard, but deliberately leaves native Git/elevation optional:
# CI and nightly arm BRIDLE_REQUIRE_NATIVE_GIT and BRIDLE_REQUIRE_ELEVATED, while
# a local noninteractive or non-admin Windows session reports its explicit skip.
#
# HOOK PARITY: run by .githooks/pre-push and mirrored by the `check-windows` CI job.
[windows]
check-windows:
    cargo clippy --workspace --exclude agent-bridle-py --all-targets --all-features -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test -p agent-bridle-core --features windows-appcontainer; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    # Windows has no authenticated Brush private transport in this release:
    # prove the facade selects safe-subset and direct Brush/carried use fails closed.
    # HOOK PARITY: mirrors the Windows private-control step in ci.yml.
    cargo test -p agent-bridle --all-features default_shell_falls_back_to_safe_subset_when_private_control_is_unsupported; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test -p agent-bridle-tool-shell --features brush,carried-coreutils --test brush_real --test carried_coreutils; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test -p agent-bridle-aclaunch --bins; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test kernel_proofs -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test net_proofs -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test handle_inheritance -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test fail_closed -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test fs_adversarial -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test descendants -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test local_deputy -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:BRIDLE_REQUIRE_APPCONTAINER='1'; cargo test -p agent-bridle-aclaunch --test nul_device_ace -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test -p agent-bridle-tool-shell --features windows-appcontainer --test windows_appcontainer_contract -- --test-threads=1; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test -p agent-bridle-tool-shell --features windows-appcontainer --test unbridle; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

[unix]
check-windows:
    @echo "not a Windows host - skipping check-windows (AppContainer backend is Windows-only)"

# Windows cross-COMPILE check (#367). `check-windows` above only does real work
# ON a Windows host, so a Linux-only local gate is structurally blind to
# Windows-only compile errors — and CI builds Windows with `-D warnings`, where
# an orphaned import is a HARD error, not a lint.
#
# Not hypothetical: #366 passed the FULL local gate and then failed Windows CI
# on `unused imports: SeekFrom and Seek`, left behind when the code using them
# moved to another crate. The gate's silence was about its own coverage, not
# about the code. (And the imports were load-bearing: had that move dropped the
# Windows append emulation instead of relocating it, the same red would have
# been silent `>>` TRUNCATION on Windows — data loss wearing an unused-import
# costume.)
#
# This is NOT a substitute for the real Windows job: no tests run, no
# AppContainer, and `-gnu` is not `-msvc`, so MSVC-specific breakage still
# surfaces only in CI. It catches the compile-error class, in seconds, before
# the push.
#
# HOOK PARITY: run by .githooks/pre-push; partial mirror (compile leg only) of
# the `check-windows` job in .github/workflows/ci.yml.
[unix]
check-windows-cross:
    #!/usr/bin/env bash
    set -uo pipefail
    target=x86_64-pc-windows-gnu
    if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
        echo "!! $target NOT INSTALLED — Windows cross-check SKIPPED locally."
        echo "!! A Windows-only compile error will not surface until CI."
        echo "!! Install once with: rustup target add $target"
        exit 0
    fi
    RUSTFLAGS="-D warnings" cargo check --workspace --exclude agent-bridle-py \
        --all-features --target "$target"

# musl compile check: newt builds its binary for x86_64-unknown-linux-musl, and the
# libc crate lacks `close_range` there, so fdguard once failed to compile on it.
# HOOK PARITY: run by .githooks/pre-push; mirrored by the `check-musl` job in
# .github/workflows/ci.yml.
[unix]
check-musl:
    #!/usr/bin/env bash
    set -uo pipefail
    target=x86_64-unknown-linux-musl
    if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
        echo "!! $target NOT INSTALLED — musl check SKIPPED locally."
        echo "!! Install once with: rustup target add $target"
        exit 0
    fi
    RUSTFLAGS="-D warnings" cargo check -p agent-bridle-fdguard --target "$target"

# Coverage gate. Uses cargo-llvm-cov if installed; skips gracefully otherwise
# so the recipe never blocks a machine that lacks the tool. Also skips when
# there are no tests yet (e.g. a fresh scaffold) — llvm-cov reports "no
# coverage data found" in that case, which is not a failure to gate on.
cov-ci:
    #!/usr/bin/env bash
    set -uo pipefail
    if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
        echo "cargo-llvm-cov not installed — skipping coverage gate (install: cargo install cargo-llvm-cov)"
        exit 0
    fi
    out="$(cargo llvm-cov --workspace --all-features --fail-under-lines 75 2>&1)"
    status=$?
    echo "$out"
    if [ "$status" -ne 0 ] && echo "$out" | grep -q "no coverage data found"; then
        echo "no coverage data (no tests instrumented yet) — skipping coverage gate"
        exit 0
    fi
    exit "$status"

# Publishability gate for the externally-consumed crate (ADR 0008). Fails if a
# change makes `agent-bridle-core` unpublishable — a git dependency, or a
# path-only required dep with no version — which would silently strand
# out-of-tree consumers (e.g. newt-agent). `--dry-run` never uploads;
# `--allow-dirty` so it runs regardless of working-tree state.
#
# HOOK PARITY: this recipe is run by .githooks/pre-push AND mirrored by the
# "Publishability gate" step in .github/workflows/ci.yml. When editing it,
# update both.
publish-check:
    #!/usr/bin/env bash
    set -euo pipefail
    err="$(mktemp)"
    trap 'rm -f "${err}"' EXIT
    if cargo publish --dry-run --allow-dirty -p agent-bridle-core 2>"${err}"; then
        cat "${err}" >&2
        exit 0
    fi
    cat "${err}" >&2
    # A lockstep version bump ALWAYS lands in this state: the workspace has moved
    # to the new version, and the internal dependency (agent-bridle-fdguard) does
    # not exist on crates.io at that version yet, because it is published by the
    # release job — first, in topological order — only after the tag. Failing here
    # would block every version bump, and the only ways out would be to skip the
    # gate or to publish one crate early from a branch. The latter is what left
    # `agent-bridle-fdguard 0.8.0-rc.2` on crates.io as an orphan with no matching
    # tag or release.
    #
    # Passing here unchecked would hide an unpublishable crate until the release,
    # so package both crates together instead: cargo resolves core's fdguard
    # requirement to the fdguard package it just built, and compiles each packaged
    # crate from its own tarball.
    #
    # PIPELINE PARITY: `.github/workflows/release.yml` and the publishability gate
    # in `.github/workflows/ci.yml` recognize this exact error class and run the
    # same `cargo package`, so the local gate and the pipelines agree about what
    # it means. CI runners start clean. Only the local gate needs to discard
    # source and build artifacts Cargo reuses for the same package version.
    if grep -qiE 'no matching package named|failed to select a version for the requirement' "${err}"; then
        echo "publish-check: an INTERNAL dependency is not on crates.io at the workspace version yet (a lockstep bump)." >&2
        echo "publish-check: packaging agent-bridle-fdguard and agent-bridle-core together instead." >&2
        pkgid="$(cargo pkgid -p agent-bridle-core)"
        version="${pkgid##*#}"
        version="${version##*@}"
        src="${CARGO_HOME:-$HOME/.cargo}/registry/src"
        debug="${CARGO_TARGET_DIR:-target}/debug"
        rm -rf -- "$src"/-*/agent-bridle-{fdguard,core}-"$version" \
            "$debug"/.fingerprint/*agent*bridle*fdguard* \
            "$debug"/deps/*agent*bridle*fdguard*
        # Not `exec`: the EXIT trap must still remove "${err}".
        cargo package --allow-dirty --locked -p agent-bridle-fdguard -p agent-bridle-core
        exit $?
    fi
    exit 1

# Build the PyO3 extension into an isolated throwaway venv and run the Python
# (Pillar A) tests (#71) — the leash invariant from the language it's published
# for. Skips gracefully when python3/maturin are absent (like cov-ci), so a push
# from a machine without the Python toolchain is not blocked. NEVER uses ~/venv.
#
# HOOK PARITY: mirrored by the `py-test` job in .github/workflows/ci.yml and run
# by .githooks/pre-push. When editing, keep all three in sync.
py-test:
    #!/usr/bin/env bash
    set -uo pipefail
    if ! command -v python3 >/dev/null 2>&1; then
        echo "python3 absent — skipping py-test"
        exit 0
    fi
    if ! command -v maturin >/dev/null 2>&1; then
        echo "maturin absent — skipping py-test (pip install 'maturin>=1.7,<2.0' pytest to enable)"
        exit 0
    fi
    venv="$(mktemp -d)/abp-pytest"
    python3 -m venv "$venv"
    # shellcheck disable=SC1091
    . "$venv/bin/activate"
    pip install -q pytest
    ( cd agent-bridle-py && maturin develop -q )
    python -m pytest agent-bridle-py/tests/ -q

# Install the project's git hooks (points core.hooksPath at .githooks).
install-hooks:
    git config core.hooksPath .githooks
    @echo "Installed git hooks (core.hooksPath -> .githooks)."

# Format in place.
fmt:
    cargo fmt --all

# Publish all crates to crates.io, IN TOPOLOGICAL ORDER (each crate before
# its dependents). cargo >= 1.66 blocks each publish until the new version is
# downloadable, so the order is causal — no sleeps needed.
#
# AUTH: run `cargo login` once, OR set CARGO_REGISTRY_TOKEN:
#     CARGO_REGISTRY_TOKEN="$(cat /path/to/your/token)" just publish-crates
#
# NOT PUBLISHED: `publish = false` internal packages (aclaunch ships inside the
# Windows binary archive; jaild is a host/deployment internal;
# ceremony/gateway are non-public work). agent-bridle-py's PyO3 arm64 linker
# issues keep it out of this crates.io path; publish its wheel via maturin.
#
# DRY_RUN=1 asks Cargo to package + verify without uploading. For a fresh
# lock-step version it verifies the independent core crate, then may stop when
# a dependent version is not yet indexed; `just publish-check` is the supported
# pre-release package verification gate.
#
# HOOK PARITY: the crate list and order here must match the publish-crates
# job's `PUBLISH_CRATES` list in .github/workflows/release.yml.
publish-crates:
    #!/usr/bin/env bash
    set -euo pipefail
    dry=""
    [ "${DRY_RUN:-0}" != "0" ] && dry="--dry-run"
    for crate in agent-bridle-fdguard agent-bridle-core agent-bridle-config agent-bridle-tool-shell agent-bridle-tool-web agent-bridle agent-bridle-mcp; do
        echo ">>> cargo publish -p ${crate} ${dry}"
        cargo publish -p "${crate}" ${dry}
    done
    echo "All agent-bridle crates published."
