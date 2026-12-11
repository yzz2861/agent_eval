``Path`` now treats a ZIP member that contains another ZIP archive as a
readable nested path.  Stored members are traversed lazily and truncated
members report the outer-file offsets at which reading failed.
