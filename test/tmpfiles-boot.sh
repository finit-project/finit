#!/bin/sh
# Verify that tmpfiles only runs the boot-only entries, the ones with
# a ! after the type, at boot or when called with --boot
set -eu

TEST_DIR=$(dirname "$0")

DIR=/tmp/boot
CONF=/tmp/boot.conf

tmpfiles()
{
    run "$FINIT_EXECPATH/tmpfiles $* $CONF"
}

assert_exists()
{
    assert "$1 exists" "$(texec sh -c "test -e $1 && echo yes || echo no")" = "$2"
}

test_teardown()
{
    say "Running test teardown."
    run "rm -rf $DIR $CONF /fastboot"
    rm -f "$NOLOGIN"
}

# Removed at boot by an r! entry in Finit's own legacy.conf
touch "${SYSROOT:-$(pwd)/$TEST_DIR/sysroot}/fastboot"

# What systemd's own tmpfiles.d has, logins are refused until boot is done
NOLOGIN="${SYSROOT:-$(pwd)/$TEST_DIR/sysroot}/etc/tmpfiles.d/nologin.conf"
mkdir -p "$(dirname "$NOLOGIN")"
echo 'f+! /run/nologin 0644 - - - "System is booting up."' > "$NOLOGIN"
echo 'f!  /run/nologin-ran' >> "$NOLOGIN"

# shellcheck source=/dev/null
. "$TEST_DIR/lib/setup.sh"

sep
say 'Finit runs the boot-only entries, and removes, at boot'
assert_exists /fastboot no

sep
say 'Logins are let in again when boot is done'
assert_exists /run/nologin-ran yes
assert_exists /run/nologin     no

run "cat > $CONF" <<CONF
d   $DIR
f   $DIR/always
f!  $DIR/boot
f+! $DIR/plus-boot - - - - text
f!+ $DIR/boot-plus - - - - text
r!  $DIR/always
CONF

sep
say 'Without --boot they are skipped'
tmpfiles --create --remove
assert_exists $DIR/always    yes
assert_exists $DIR/boot      no
assert_exists $DIR/plus-boot no
assert_exists $DIR/boot-plus no

sep
say 'With --boot they run, remove before create'
tmpfiles --create --remove --boot
assert_exists $DIR/boot      yes
assert "Modifiers in any order" "$(texec cat $DIR/plus-boot $DIR/boot-plus)" = "texttext"
assert_exists $DIR/always    yes
tmpfiles --remove --boot
assert_exists $DIR/always    no
