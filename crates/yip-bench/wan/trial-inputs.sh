#!/usr/bin/env bash
# Checks the WAN benchmark workflow's trial inputs and prints them as
# key=value lines for $GITHUB_OUTPUT. The inputs come in through the
# environment only, never through the command line or a shell line:
#   INPUT_TRIAL             "true" or "false" (default false)
#   INPUT_MAX_LIFETIME_MIN  minutes until the instances power off, 10-400
#                           (default 400)
#   INPUT_ONLY              contenders to run, space-separated, each from
#                           contenders.sh's TUNNELS (default: all)
#   INPUT_MODE              aws, static or aws-poweroff (default aws).
#                           aws-poweroff is the power-off trial: no
#                           provisioning, no benchmark; it needs trial=true,
#                           a lifetime of at most 60 min and no `only`.
# A trial opens no results pull request, and its artifact is marked as one.
# A shorter lifetime or a subset is accepted only for a trial: a full run
# with either would be cut short or incomplete. Anything else fails, naming
# the input but not echoing its value.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "::error::$*" >&2; exit 1; }

# The known contenders, read from contenders.sh's TUNNELS line without
# sourcing it.
known_line="$(grep -E '^TUNNELS=\(' "$HERE/contenders.sh" | head -n1)"
[ -n "$known_line" ] || die "trial-inputs: no TUNNELS list in contenders.sh"
known_line="${known_line#TUNNELS=(}"
known_line="${known_line%)}"
read -r -a KNOWN <<<"$known_line"

trial="${INPUT_TRIAL:-false}"
case "$trial" in
    true|false) ;;
    *) die "trial must be true or false" ;;
esac

life="${INPUT_MAX_LIFETIME_MIN:-400}"
# =~ matches the whole string, so a newline cannot slip through.
[[ "$life" =~ ^[0-9]{1,3}$ ]] || die "max_lifetime_min must be a whole number of minutes, 10-400"
life=$((10#$life))
{ [ "$life" -ge 10 ] && [ "$life" -le 400 ]; } || die "max_lifetime_min must be 10-400"

only_in="${INPUT_ONLY:-}"
# Letters, digits, '-' and single spaces only; the names are checked below.
if [ -n "$only_in" ]; then
    [[ "$only_in" =~ ^[a-z0-9-]+( [a-z0-9-]+)*$ ]] || die "only must be contender names separated by single spaces"
fi
only=()
for name in $only_in; do
    found=0
    for k in "${KNOWN[@]}"; do [ "$name" = "$k" ] && found=1; done
    [ "$found" = 1 ] || die "only: unknown contender (known: ${KNOWN[*]})"
    dup=0
    for o in "${only[@]+"${only[@]}"}"; do [ "$o" = "$name" ] && dup=1; done
    [ "$dup" = 1 ] || only+=("$name")
done

mode="${INPUT_MODE:-aws}"
case "$mode" in
    aws|static) ;;
    aws-poweroff)
        [ "$trial" = true ] || die "mode aws-poweroff is a trial (trial=true)"
        [ "$life" -le 60 ] || die "mode aws-poweroff needs max_lifetime_min of at most 60"
        [ "${#only[@]}" -eq 0 ] || die "mode aws-poweroff runs no contenders (only must be empty)"
        ;;
    *) die "mode must be aws, static or aws-poweroff" ;;
esac

if [ "$trial" != true ]; then
    [ "$life" -eq 400 ] || die "max_lifetime_min other than 400 is for a trial only (trial=true)"
    [ "${#only[@]}" -eq 0 ] || die "only is for a trial only (trial=true)"
fi

echo "trial=$trial"
echo "max_lifetime_min=$life"
echo "only=${only[*]+"${only[*]}"}"
