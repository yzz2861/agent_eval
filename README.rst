======
dnfile
======


.. image:: https://github.com/malwarefrank/dnfile/actions/workflows/lint.yml/badge.svg
        :target: https://github.com/malwarefrank/dnfile/actions/workflows/lint.yml
.. image:: https://img.shields.io/pypi/v/dnfile.svg
        :target: https://pypi.python.org/pypi/dnfile
.. image:: https://img.shields.io/pypi/dm/dnfile
        :target: https://pypistats.org/packages/dnfile


Parse .NET executable files.


* Free software: MIT license


Features
--------

* Parse as much as we can, even if the file is partially malformed.
* Easy to use.  Developed with IDE autocompletion in mind.


Quick Start
-----------

.. code-block:: shell

   pip install dnfile

Then create a simple program that loads a .NET binary, parses it, and displays
information about the streams and Metadata Tables.

.. code-block:: python

   import sys
   import dnfile

   filepath = sys.argv[1]

   pe = dnfile.dnPE(filepath)
   pe.print_info()


Everything is an object, and raw structure values are stored in an object's "struct"
attribute.  The CLR directory entry object is accessible from the "net"
attribute of a dnPE object.


.. code-block:: python

    import dnfile
    import hashlib

    pe = dnfile.dnPE(FILEPATH)

    # access the directory entry raw structure values
    pe.net.struct

    # access the metadata raw structure values
    pe.net.metadata.struct

    # access the streams
    for s in pe.net.metadata.streams_list:
        if isinstance(s, dnfile.stream.MetaDataTables):
            # how many Metadata tables are defined in the binary?
            num_of_tables = len(s.tables_list)

    # the last Metadata tables stream can also be accessed by a shortcut
    num_of_tables = len(pe.net.mdtables.tables_list)

    # create a set to hold the hashes of all resources
    res_hash = set()
    # access the resources
    for r in pe.net.resources:
        # if resource data is a simple byte stream
        if isinstance(r.data, bytes):
            # hash it and add the hash to the set
            res_hash.add(hashlib.sha256(r.data).hexdigest())
        # if resource data is a ResourceSet, a dotnet-specific datatype
        elif isinstance(r.data, dnfile.resource.ResourceSet):
            # if there are no entries
            if not r.data.entries:
                # skip it
                continue
            # for each entry in the ResourceSet
            for entry in r.data.entries:
                # if it has data
                if entry.data:
                    # hash it and add the hash to the set
                    res_hash.add(hashlib.sha256(entry.data).hexdigest())


Read-only CIL control flow
--------------------------

``dnfile`` can inspect method bodies without loading an assembly or executing
IL.  Each MethodDef retains its raw body interval, even when that body fails
integrity validation.  A malformed method is isolated from the others.

.. code-block:: python

    import dnfile

    pe = dnfile.dnPE(FILEPATH)
    for record in pe.net.iter_method_records():
        if record.view is None:
            continue
        print(record.method_rid, record.byte_range, record.view.integrity_proven)
        for violation in record.view.violations:
            print(violation.kind, violation.edge, violation.raw_source_offset)

Synthetic method body bytes can be parsed directly, which is useful for
security tooling and tests:

.. code-block:: python

    view = dnfile.cil.parse_method_body(method_body_bytes, file_offset=0x400)
    view.header.code_size
    view.instructions[0].offset, view.instructions[0].raw_offset
    view.branch_edges
    view.exception_regions
    view.integrity_proven

The view decodes tiny and fat method headers, instruction boundaries, branch
and switch targets, and small/fat exception handling clauses.  It validates
branch targets, filter and finally terminators, and nesting of protected,
handler, and filter intervals.  Unsupported instructions and malformed ranges
make ``integrity_proven`` false while retaining partial instructions, the
minimal reported violation edge, and raw file offsets for evidence.


TODO
----

* more tests
* Documentation on readthedocs


Credits
-------

This package was created with Cookiecutter_ and the `audreyr/cookiecutter-pypackage`_ project template.

.. _Cookiecutter: https://github.com/audreyr/cookiecutter
.. _`audreyr/cookiecutter-pypackage`: https://github.com/audreyr/cookiecutter-pypackage
