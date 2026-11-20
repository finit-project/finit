#!/bin/sh
# Verify tmpfiles --clean, removing what is older than the age of an entry
set -eu

TEST_DIR=$(dirname "$0")

DIR=/tmp/clean
CONF=/tmp/clean.conf

clean()
{
    run "cat > $CONF"
    run "/libexec/finit/tmpfiles --clean $CONF"
}

assert_left()
{
    assert "Left in $1: $2" "$(texec ls "$1" | tr '\n' ' ')" = "$2"
}

test_teardown()
{
    say "Running test teardown."
    run "umount $DIR/old/mnt 2>/dev/null; rm -rf $DIR $CONF"
}

# shellcheck source=/dev/null
. "$TEST_DIR/lib/setup.sh"

run "mkdir -p $DIR/old/mnt $DIR/old/sub $DIR/young; touch $DIR/old/file $DIR/old/sub/file $DIR/young/file"
run "mount -t tmpfs none $DIR/old/mnt; touch $DIR/old/mnt/file"
sleep 2

sep
say 'Only what is older than the age is removed, and nothing on another file system'
clean <<CONF
d $DIR/old   - - - 1s
d $DIR/young - - - 1h
CONF
assert_left $DIR/young   "file "
assert_left $DIR/old     "mnt "
assert_left $DIR/old/mnt "file "

sep
say 'x keeps a path and what is in it, X only the path itself'
run "mkdir -p $DIR/keep/all $DIR/keep/dir; touch $DIR/keep/file $DIR/keep/all/file $DIR/keep/dir/file"
sleep 2
clean <<CONF
d $DIR/keep - - - 1s
x $DIR/keep/a*
X $DIR/keep/dir/
CONF
assert_left $DIR/keep     "all dir "
assert_left $DIR/keep/all "file "
assert_left $DIR/keep/dir ""

sep
say 'Age 0 removes everything, no age nothing'
run "mkdir -p $DIR/zero $DIR/none; touch $DIR/zero/file $DIR/none/file"
clean <<CONF
d $DIR/zero - - - 0
d $DIR/none - - - -
d $DIR/none
CONF
assert_left $DIR/zero ""
assert_left $DIR/none "file "
