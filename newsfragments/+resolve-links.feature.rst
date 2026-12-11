Added ``Path.readlink`` and ``Path.resolve`` for resolving in-archive
symlinks. ``resolve`` follows a chain of links to the final readable
target, examining each link at most once, and reports the position of
missing targets, loops, and targets that point outside the archive.
