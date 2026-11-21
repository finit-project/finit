tmpfiles TODO
=============

What `tmpfiles` lacks compared to [tmpfiles.d(5)][], from a read of
`src/tmpfiles.c` in November 2026.  Ranked: first what Finit's own
files or common packages already rely on, last what few will miss.

[tmpfiles.d(5)]: https://www.freedesktop.org/software/systemd/man/tmpfiles.d.html


1. Remaining types and modifiers
--------------------------------

* `z` and `Z` only set the SELinux label when `restorecon` is installed


2. Command line
---------------

Missing options: `--root`, `--replace`, and `--purge`.
