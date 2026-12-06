Commandline Utilities
=====================

The JSON patch package contains the commandline utilities ``jsondiff`` and
``jsonpatch``.

Both utilities read JSON files as UTF-8. When ``jsonpatch`` modifies a file
in-place, it also writes UTF-8.

If a file cannot be read or written, is not valid JSON, or if the patch
cannot be applied, both print a one-line error message to standard error and
exit with status 2. ``jsondiff`` exits with status 1 if the files differ,
like ``diff``, and with 0 if they are equal.

``jsondiff``
------------

The program ``jsondiff`` can be used to create a JSON patch by comparing two
JSON files ::

    usage: jsondiff [-h] [--indent INDENT] [-u] [-t] [-v] FILE1 FILE2

    Diff two JSON files

    positional arguments:
      FILE1
      FILE2

    options:
      -h, --help            show this help message and exit
      --indent INDENT       Indent output by n spaces
      -u, --preserve-unicode
                            Output Unicode character as-is without using Code
                            Point
      -t, --test-ops        Precede each remove and replace operation by a test of
                            the value it changes
      -v, --version         show program's version number and exit

Example
^^^^^^^

.. code-block:: bash

    # inspect JSON files
    $ cat a.json
    { "a": [1, 2], "b": 0 }

    $ cat b.json
    { "a": [1, 2, 3], "c": 100 }

    # show patch in "dense" representation
    $ jsondiff a.json b.json
    [{"op": "remove", "path": "/b"}, {"op": "add", "path": "/c", "value": 100}, {"op": "add", "path": "/a/2", "value": 3}]

    # show patch with some indentation
    $ jsondiff a.json b.json --indent=2
    [
      {
        "op": "remove",
        "path": "/b"
      },
      {
        "op": "add",
        "path": "/c",
        "value": 100
      },
      {
        "op": "add",
        "path": "/a/2",
        "value": 3
      }
    ]



``jsonpatch``
-------------

The program ``jsonpatch`` is used to apply JSON patches on JSON files. ::

    usage: jsonpatch [-h] [--indent INDENT] [-b] [-i] [-v] [-u] ORIGINAL [PATCH]

    Apply a JSON patch on a JSON file

    positional arguments:
      ORIGINAL              Original file
      PATCH                 Patch file (read from stdin if omitted)

    options:
      -h, --help            show this help message and exit
      --indent INDENT       Indent output by n spaces
      -b, --backup          Back up ORIGINAL if modifying in-place
      -i, --in-place        Modify ORIGINAL in-place instead of to stdout
      -v, --version         show program's version number and exit
      -u, --preserve-unicode
                            Output Unicode character as-is without using Code
                            Point

Example
^^^^^^^

.. code-block:: bash

    # create a patch
    $ jsondiff a.json b.json > patch.json

    # show the result after applying a patch
    $ jsonpatch a.json patch.json
    {"a": [1, 2, 3], "c": 100}

    $ jsonpatch a.json patch.json --indent=2
    {
      "a": [
        1,
        2,
        3
      ],
      "c": 100
    }

    # pipe result into new file
    $ jsonpatch a.json patch.json --indent=2 > c.json

    # c.json now equals b.json, so there is no difference to print
    $ jsondiff b.json c.json

``jsonpatch-order``
-------------------

The program ``jsonpatch-order`` analyzes two patches that were built against
the same base document (for example two collaborators editing one parts
drawing). It reports which whole-patch orders apply unchanged, marks pointer
dependencies caused by array index shifts (such as a ``move`` reordering an
array), and lists command pairs that cannot be swapped in both orders. By
default it prints the merged patch with shifted paths rewritten so it
applies to the base document; ``--report`` prints the full analysis as JSON.

::

    usage: jsonpatch-order [-h] [--label-a LABEL_A] [--label-b LABEL_B]
                           [--indent INDENT] [-u] [--report] [--no-rewrite]
                           [-o OUTPUT] [-v] BASE PATCH_A PATCH_B

Example
^^^^^^^

For the array-move dependency scenario, the merged patch rewrites the
shifted paths (for example ``/parts/1`` becomes ``/parts/0`` after the
move) and applies to the base document::

    jsonpatch-order parts.json patch-a.json patch-b.json

Use ``--report`` to inspect dependencies, order-sensitive command pairs and
the feasible raw orders as JSON. The runnable two-group verification
(unrelated edits and move-dependent edits on a parts drawing) is
``verify_parts_drawing.py`` in the repository root; it writes the merged
patches and the report to ``verify_output/``.

The exit status is 0 when the merged patch is produced; it is 3 when the
merged patch is not applicable, and 2 for input or patch errors.
