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


3. Smaller things
------------------

* Files are processed one directory at a time.  tmpfiles.d(5) sorts
  all of them by name, whatever directory they are in, so `00-x.conf`
  in `/etc` should run before `50-y.conf` in `/usr/lib`.  Sorting is
  not enough: with two entries for the same path systemd goes by the
  first and Finit runs both, so the last one wins.  Today that is the
  one in `/etc`, which is what an admin expects.  Sorted by name it
  would be the one in `/usr/lib`.  Both changes have to go in together
* A relative path is taken as it is, tmpfiles.d(5) only has absolute
  ones
* `a` and `A` handle an ACL of at most 32 entries, a path with more is
  left as it is, with a warning
* `mksubsys()` in `src/util.c` is unused
