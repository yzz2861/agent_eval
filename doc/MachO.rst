:mod:`macholib.MachO` --- Utilities for reading and writing Mach-O headers
==========================================================================

.. module:: macholib.MachO
   :synopsis: Utilities for reading and writing Mach-O headers

This module defines a class :class:`Macho`, which enables reading
and writing the Mach-O header of an executable file or dynamic
library on MacOS X.

.. function:: lc_str_value(offset, cmd_info)

   Returns the bytes for an ``lc_str`` value, given the *offset*
   of type ``lc_str`` and the ``cmd_info`` that contains the
   structure that contains the ``lc_str`` value. ``cmd_info`` is
   and item in the ``commands`` attribute of a MachOHeader instance.


.. class:: MachO(filename, allow_unknown_load_commands=False)

   Creates a MachO object by reading the Mach-O headers from
   *filename*.

   The *filename* should refer to an existing file in Mach-O
   format, and can refer to fat (universal) binaries.

   When *allow_unknown_load_commands* is false the instance will
   raise an error when the specified file contains unknown
   load commands.

   .. versionchanged: 1.16

      Added the *allow_unknown_load_commands* argument.

.. note:: more information will be added later


Static file/VM mapping
----------------------

The header-only mapping table is available through
``MachO.mapping_table(page_size=0x1000)`` and
``MachOHeader.mapping_table(page_size=0x1000)``.  It does not use dyld,
a running process, or mapped executable memory, and it does not read
section contents.

The returned :class:`macholib.macho_map.MappingTable` keeps coordinates
separate:

* ``FILE local=... absolute=...`` identifies both the offset relative to
  the slice and the offset in the containing (possibly fat) file.
* ``VM`` identifies an address in exactly one slice.  Identical VM ranges
  in different slices are not reported as aliases.

Zero-fill sections such as ``S_ZEROFILL``, ``S_GB_ZEROFILL`` and
``S_THREAD_LOCAL_ZEROFILL`` are represented as mappings with no file
bytes.  Segment tails where ``filesize < vmsize`` are zero-filled as well.

``MappingTable.pages`` contains pages with multiple mapping candidates.
Their ``status`` is one of ``alias`` (all overlapping candidates resolve
to the same file bytes or to zero-fill), ``ambiguous`` (overlapping
candidates resolve to different contents), or ``split`` (different
candidates share a page without overlapping bytes).
