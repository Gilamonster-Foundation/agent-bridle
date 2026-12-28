#!/usr/bin/env bash
# Exercise Git's pre-push stdin protocol without contacting a remote.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The SHA-1 fixture cannot use every valid SHA-256 caller setting. Give
# both fixtures a private config and keep the explicit branch pin tested.
printf '[init]\n\tdefaultBranch = invalid..initial\n' > "$tmp/gitconfig"
export GIT_CONFIG_GLOBAL="$tmp/gitconfig" GIT_CONFIG_NOSYSTEM=1

# A push hook inherits the caller's repository settings. Clear them before
# git init so each bare fixture uses its own config and object database.
repo_vars=$(git rev-parse --local-env-vars)
while IFS= read -r var; do
    unset "$var"
done <<< "$repo_vars"

cat > "$tmp/just" <<'STUB'
#!/usr/bin/env bash
echo "stub reached: $*" >&2
exit 37
STUB
chmod +x "$tmp/just"
export PATH="$tmp:$PATH"

failures=0
expect_hook() {
    local name=$1 expected=$2 status=0 message='stub reached: check-security'
    if [[ $expected == 0 ]]; then
        message='[pre-push] only ref deletions; skipping gates'
    fi
    env GIT_DIR="$repo" "${@:3}" .githooks/pre-push > "$tmp/out" 2> "$tmp/err" || status=$?
    if [[ $status == "$expected" && ! -s "$tmp/out" ]] && grep -Fxq "$message" "$tmp/err"; then
        echo "PASS $format/$name"
    else
        echo "FAIL $format/$name (expected $expected, got $status)" >&2
        cat "$tmp/err" >&2
        failures=$((failures + 1))
    fi
}

# Inject a failed stream read after delivering a complete, valid prefix.
mkdir "$tmp/read-error"
cat > "$tmp/read-error/tr" <<'STUB'
#!/usr/bin/env bash
cat
exit 1
STUB
chmod +x "$tmp/read-error/tr"

for format in sha1 sha256; do
    repo="$tmp/$format.git"
    git init --quiet --bare --template= --initial-branch=fixture --object-format="$format" "$repo"
    width=40 other_width=64
    if [[ $format == sha256 ]]; then
        width=64 other_width=40
    fi
    printf -v zero '%0*d' "$width" 0
    printf -v old '%0*x' "$width" 10
    printf -v new '%0*x' "$width" 11
    printf -v other_zero '%0*d' "$other_width" 0
    printf -v other_old '%0*x' "$other_width" 10
    dest=refs/heads/topic
    deletion="(delete) $zero $dest $old"
    creation="$dest $new $dest $zero"
    update="$dest $new $dest $old"

    expect_hook single-delete 0 <<< "$deletion"
    expect_hook delete-branch-and-tag 0 <<< "$deletion"$'\n'"(delete) $zero refs/tags/v1 $old"
    expect_hook create-branch 37 <<< "$creation"
    expect_hook update-existing-branch 37 <<< "$update"
    expect_hook delete-then-update 37 <<< "$deletion"$'\n'"$creation"
    expect_hook update-then-delete 37 <<< "$creation"$'\n'"$deletion"
    expect_hook empty 37 < /dev/null

    expect_hook wrong-marker 37 <<< "$dest $zero $dest $old"
    expect_hook uppercase-marker 37 BASHOPTS=nocasematch <<< "(DELETE) $zero $dest $old"
    expect_hook source-with-spaces 37 <<< "source 0 word $new $dest $old"
    expect_hook short-null-id 37 <<< "(delete) 0 $dest $old"
    expect_hook other-object-format 37 <<< "(delete) $other_zero $dest $other_old"
    expect_hook short-remote-id 37 <<< "(delete) $zero $dest a"
    expect_hook nonhex-remote-id 37 <<< "(delete) $zero $dest @${old:1}"
    expect_hook missing-field 37 <<< "(delete) $zero $dest"
    expect_hook extra-field 37 <<< "$deletion extra"
    expect_hook invalid-ref 37 <<< "(delete) $zero refs/heads/topic..old $old"
    expect_hook tab-separator 37 <<< "(delete)"$'\t'"$zero $dest $old"
    expect_hook embedded-nul 37 < <(printf '(delete)\0 %s %s %s\n' "$zero" "$dest" "$old")
    expect_hook partial-final-record 37 < <(printf '%s\n%s' "$deletion" "$update")
    expect_hook unterminated-deletion 37 < <(printf '%s\n%s' "$deletion" "$deletion")
    expect_hook trailing-cr 37 < <(printf '%s\n\r' "$deletion")
    PATH="$tmp/read-error:$PATH" expect_hook read-error-after-delete 37 <<< "$deletion"
done
(( failures == 0 ))
