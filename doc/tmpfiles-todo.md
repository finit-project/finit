tmpfiles TODO
=============

What `tmpfiles` lacks compared to [tmpfiles.d(5)][] and
systemd-tmpfiles(8), from a read of `src/tmpfiles.c` in November 2026.

[tmpfiles.d(5)]: https://www.freedesktop.org/software/systemd/man/tmpfiles.d.html

* `z` and `Z` only set the SELinux label when `restorecon` is installed,
  and no other entry sets a label on what it creates.  Doing it without
  the program needs libselinux
* `--root` needs chroot(2), so it cannot be run as a regular user, or
  under fakeroot when a root file system is built.  The `%b` specifier
  does not work there, the root has no `/proc`
* No `--image`, `--user`, or `--tldr`, and no btrfs subvolumes: `v`, `q`,
  and `Q` make a plain directory
* An entry whose argument comes from a credential, `^`, is skipped
