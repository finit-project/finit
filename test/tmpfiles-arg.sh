#!/bin/sh
# Verify how tmpfiles reads the argument, the last field of an entry
set -eu

TEST_DIR=$(dirname "$0")

DIR=/tmp/arg
CONF=/tmp/arg.conf

test_teardown()
{
    say "Running test teardown."
    run "rm -rf $DIR $CONF"
}

# shellcheck source=/dev/null
. "$TEST_DIR/lib/setup.sh"

run "cat > $CONF" <<CONF
d  $DIR         -     -  -   -    -
L  $DIR/aligned -     -  -   -    	/dev/null
f  $DIR/dash    -     -  -   -    -
f  $DIR/text    -     -  -   -    two words
CONF
run "/libexec/finit/tmpfiles --create $CONF"

say 'Space between the age and the argument is not part of the argument'
assert "Link target"  "$(texec readlink $DIR/aligned)" = "/dev/null"
assert "File content" "$(texec cat $DIR/text)"         = "two words"

say 'A lone - is no argument'
assert "Empty file"   "$(texec stat -c %s $DIR/dash)"  = "0"
