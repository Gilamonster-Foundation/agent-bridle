#!/usr/bin/env bash
# A deletion-only push must succeed without just. Every push that supplies
# an object to publish must still reach the first gate, even among deletions.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/just" <<'STUB'
#!/usr/bin/env bash
echo "stub reached: $*" >&2
exit 37
STUB
chmod +x "$tmp/just"
export PATH="$tmp:$PATH"

old=$(printf '%040d' 1)
zero=$(printf '%040d' 0)
delete="(delete) $zero refs/heads/old $old"
other_delete="(delete) $zero refs/heads/other $old"
update="refs/heads/new $old refs/heads/new $zero"

# stdout belongs to Git's remote helper, including on the early exit.
if ! .githooks/pre-push > "$tmp/out" 2> "$tmp/err" <<< "$delete"; then
    cat "$tmp/err" >&2
    exit 1
fi
test ! -s "$tmp/out"
grep -qi 'delet' "$tmp/err"
.githooks/pre-push > "$tmp/out" 2> "$tmp/err" <<< "$delete"$'\n'"$other_delete"
test ! -s "$tmp/out"

expect_gate() {
    local status=0
    .githooks/pre-push > "$tmp/out" 2> "$tmp/err" || status=$?
    test "$status" = 37
    grep -Fxq 'stub reached: check-security' "$tmp/err"
    test ! -s "$tmp/out"
}
expect_gate <<< "$update"
expect_gate <<< "$delete"$'\n'"$update"
expect_gate <<< "$update"$'\n'"$delete"
expect_gate < /dev/null
echo "deletions skipped the gates; updates, mixed pushes and empty input reached just"
