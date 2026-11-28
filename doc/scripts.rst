Command-line tools
==================

python -m macholib find
-----------------------

Usage::

        $ python -mmacholib find dir...

Print the paths of all MachO binaries
in the specified directories.

python -m macholib standalone
-----------------------------

Usage::

        $ python -m macholib standalone appbundle...

Convert one or more application bundles into
standalone bundles. That is, copy all non-system
shared libraries and frameworks used by the bundle
into the bundle and rewrite load commands.

python -mmacholib dump
----------------------

Usage::

        $ python -mmacholib dump dir...

Prints information about all architectures in a
Mach-O file as well as all libraries it links
to.

python -m macholib ranges
-------------------------

Usage::

        $ python -mmacholib ranges file [--offset N] [--space file|vm] [--slice N]

Print the segment/section range ledger for a Mach-O file.  With ``--offset``
the command prints the intervals covering that offset together with the
declarations and conflict reasons behind the conclusion.  Add ``--json`` for
a machine-readable report.
