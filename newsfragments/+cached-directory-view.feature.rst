Repeated ``Path.glob`` and ``Path.iterdir`` queries against the same
directory of a read-only archive now reuse a cached view of that
directory's members instead of scanning every name in the archive.
