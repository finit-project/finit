#!/bin/sh
# Verify tmpfiles --purge, which removes what the entries marked with a
# $ make, for when a package is uninstalled
set -eu

TEST_DIR=$(dirname "$0")

DIR=/tmp/purge
CONF=/tmp/purge.conf

test_teardown()
{
    say "Running test teardown."
    run "rm -rf $DIR $CONF"
}

# shellcheck source=/dev/null
. "$TEST_DIR/lib/setup.sh"

run "cat > $CONF" <<CONF
d   $DIR
d\$ $DIR/state
f\$ $DIR/state/file - - - - text
f\$ $DIR/file
L\$ $DIR/link       - - - - file
e\$ $DIR/glob-*
d   $DIR/kept
f   $DIR/kept/file
r\$ $DIR/other
CONF
run "$FINIT_EXECPATH/tmpfiles --create $CONF"
run "mkdir $DIR/glob-1 $DIR/glob-2 $DIR/state/more; touch $DIR/other"

say 'Only tells what it would do with --dry-run'
out=$(texec "$FINIT_EXECPATH/tmpfiles" --dry-run --purge "$CONF")
assert "Entries with a \$, a path before the one above it" "$(echo "$out" | tr '\n' ';')" \
       = "purge f\$ $DIR/state/file;purge d\$ $DIR/state;purge f\$ $DIR/file;purge L\$ $DIR/link;purge e\$ $DIR/glob-*;"

sep
say 'Removes what the entries with a $ make, and nothing else'
run "$FINIT_EXECPATH/tmpfiles --purge $CONF"
assert "What is left" "$(texec ls $DIR | tr '\n' ' ')" = "kept other "
assert "And in it"    "$(texec ls $DIR/kept)"          = "file"

sep
say 'Needs a file, it is not for all of the tmpfiles.d files'
assert "Refused without one" "$(texec sh -c "$FINIT_EXECPATH/tmpfiles --purge >/dev/null 2>&1; echo \$?")" = "1"
