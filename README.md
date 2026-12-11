# python-cabarchive

Contributors welcome, either adding new functionality or fixing bugs.

Documentation available here: https://python-cabarchive.readthedocs.io/

See also: https://msdn.microsoft.com/en-us/library/bb417343.aspx

## Selective member reads

The regular CabArchive parser verifies and decompresses every block in a
folder. When only one small member is required from a large in-memory CAB, use
the bounded member reader:

    from cabarchive import read_member

    receipt = read_member(cab_bytes, "receipt.dat")

CabMemberReader also provides read, read_member, and dictionary-style access.
It follows and checks the MSZIP block chain needed for the selected member and
copies only the member exact byte range. Corruption in blocks after that
chain does not block the member read; CabArchive(cab_bytes) still checks the
complete archive and raises CorruptionError for damage elsewhere.

# Release Process

These notes are probably only for the maintainer of this module!

    make pkg
    ./env/bin/twine upload dist/*
