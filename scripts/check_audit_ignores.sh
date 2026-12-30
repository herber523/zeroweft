#!/bin/sh
# Fail if the temporary cargo-audit ignores in .cargo/audit.toml have expired.
#
# The expiry date is recorded in two places, and both are checked:
#   - .cargo/audit.toml:  "# Audit-ignore expiry: YYYY-MM-DD"
#   - SECURITY.md:        "... temporarily ignored ... until YYYY-MM-DD"
#
# Exit status:
#   0  every recorded expiry date is today or in the future
#   1  an expiry date has passed, or no expiry date is recorded at all
#      (fail closed, so deleting the date cannot make the ignores permanent)
#
# Intended CI step (add to .github/workflows/ci.yml next to `cargo audit`):
#   - name: Check cargo-audit ignore expiry
#     run: sh scripts/check_audit_ignores.sh

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(dirname -- "$script_dir")

today=$(date -u +%F)
status=0
found=0

for file in "$repo_root/.cargo/audit.toml" "$repo_root/SECURITY.md"; do
    if [ ! -f "$file" ]; then
        echo "check_audit_ignores: missing file: $file" >&2
        status=1
        continue
    fi

    # Only dates on lines that talk about expiry count, so unrelated dates
    # elsewhere in the files are ignored.
    dates=$(grep -iE 'expir|until' "$file" \
        | grep -Eo '[0-9]{4}-[0-9]{2}-[0-9]{2}' || true)

    if [ -z "$dates" ]; then
        echo "check_audit_ignores: no audit-ignore expiry date recorded in $file" >&2
        status=1
        continue
    fi

    for expiry in $dates; do
        found=1
        # ISO dates (YYYY-MM-DD) compare correctly as strings.
        if [ "$today" \> "$expiry" ]; then
            echo "check_audit_ignores: audit ignores in $file expired on $expiry (today is $today)." >&2
            echo "Re-review the ignored advisories (see SECURITY.md / Issue #6):" >&2
            echo "remove the ignores if fixed upstream, or consciously extend the" >&2
            echo "expiry date in both .cargo/audit.toml and SECURITY.md." >&2
            status=1
        else
            echo "check_audit_ignores: $file expiry $expiry OK (today is $today)"
        fi
    done
done

if [ "$found" -eq 0 ]; then
    echo "check_audit_ignores: no expiry dates found; failing closed." >&2
    status=1
fi

exit "$status"
