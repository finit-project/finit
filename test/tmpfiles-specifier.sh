#!/bin/sh
# Verify the % specifiers of tmpfiles.d(5), in the path and the argument
set -eu

TEST_DIR=$(dirname "$0")

DIR=/tmp/specifier
CONF=/tmp/specifier.conf

test_teardown()
{
    say "Running test teardown."
    run "rm -rf $DIR $CONF /etc/os-release"
}

# shellcheck source=/dev/null
. "$TEST_DIR/lib/setup.sh"

run "cat > /etc/os-release" <<OS
NAME="Finit Test"
ID=finit-test
VERSION_ID="1.2"
OS

run "cat > $CONF" <<CONF
d $DIR
f $DIR/os-%o-%w
f $DIR/arch-%a
f $DIR/variant-%W
f $DIR/host-%H
f $DIR/kernel-%v
f $DIR/machine-%m
f $DIR/boot-%b
f $DIR/100%%
f $DIR/end%
f $DIR/unknown - - - - %!
f $DIR/arg - - - - %T %V %t %S %C %L %h %u %U %g %G %l
CONF
run "$FINIT_EXECPATH/tmpfiles --create $CONF"

host=$(texec hostname)
assert "Hostname"       "$(texec ls $DIR/host-"$host")"                    = "$DIR/host-$host"
assert "Kernel release" "$(texec ls $DIR/kernel-"$(texec uname -r)")"      = "$DIR/kernel-$(texec uname -r)"
assert "Machine ID"     "$(texec ls $DIR/machine-"$(texec cat /etc/machine-id)")" = "$DIR/machine-$(texec cat /etc/machine-id)"
boot=$(texec cat /proc/sys/kernel/random/boot_id | tr -d -)
assert "Boot ID"        "$(texec ls $DIR/boot-"$boot")"                    = "$DIR/boot-$boot"
assert "Percent"        "$(texec ls $DIR/100%)"                            = "$DIR/100%"
assert "In the argument" "$(texec cat $DIR/arg)" = "/tmp /var/tmp /run /var/lib /var/cache /var/log /root root 0 root 0 ${host%%.*}"
assert "Skipped: a lone % and an unknown specifier" "$(texec sh -c "ls $DIR | grep -c -e end -e unknown")" = "0"
assert "OS ID and version" "$(texec ls $DIR/os-finit-test-1.2)"           = "$DIR/os-finit-test-1.2"
assert "Architecture"      "$(texec sh -c "ls $DIR | grep -c '^arch-.'")" = "1"
assert "Empty when not in os-release" "$(texec ls $DIR/variant-)" = "$DIR/variant-"

sep
say "%T and %V follow \$TMPDIR when it is a directory"
run "cat > $CONF" <<CONF
f $DIR/tmpdir - - - - %T %V
CONF
run "TMPDIR=$DIR $FINIT_EXECPATH/tmpfiles --create $CONF"
assert "From the environment" "$(texec cat $DIR/tmpdir)" = "$DIR $DIR"
run "rm $DIR/tmpdir; TMPDIR=/no/such/dir $FINIT_EXECPATH/tmpfiles --create $CONF"
assert "Not a directory"      "$(texec cat $DIR/tmpdir)" = "/tmp /var/tmp"
