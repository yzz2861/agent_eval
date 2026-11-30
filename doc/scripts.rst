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

python -mmacholib map
---------------------

Usage::

        $ python -mmacholib map [options] file...

Prints a static file/virtual-address mapping table for each slice of a
Mach-O file.  File offsets are shown both relative to the slice and as
absolute offsets in the containing file.  Zero-fill ranges have no file
offset.  Pages with multiple mappings are classified as ``alias``,
``ambiguous``, or ``split``.

Useful options are ``--page-size SIZE``, ``--vm ADDRESS``, ``--file
OFFSET``, ``--slice INDEX``, and ``--json``.  The command only reads
Mach-O headers and never loads or executes the binary.
