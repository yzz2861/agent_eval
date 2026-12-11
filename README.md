# python-cabarchive

Contributors welcome, either adding new functionality or fixing bugs.

Documentation available here: https://python-cabarchive.readthedocs.io/

See also: https://msdn.microsoft.com/en-us/library/bb417343.aspx

# Legacy filenames

Names with the CAB UTF-8 attribute are always decoded as UTF-8. Names without
that attribute use the code page passed as ``encoding`` (``cp1252`` by default):

    arc = CabArchive(buf, encoding="cp1252")
    for entry in arc.entries:
        print(entry.entry_index, entry.raw_filename, entry.filename,
              entry.name_source)  # unicode, legacy or corrupt

Every directory entry keeps its exact ``raw_filename`` bytes. A name that
cannot be decoded is reported in ``arc.errors`` and only that entry has
``filename is None``; the remaining entries stay readable. Use
``arc.get_entry(name, occurrence=N)`` when two entries share a display name.

# Release Process

These notes are probably only for the maintainer of this module!

    make pkg
    ./env/bin/twine upload dist/*
