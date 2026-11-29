filetype.py |PyPI| |Pyversions| |API|
=====================================

Small and dependency free `Python`_ package to infer file type and MIME
type checking the `magic numbers`_ signature of a file or buffer.

This is a Python port from `filetype`_ Go package.

Features
--------

-  Simple and friendly API
-  Supports a `wide range`_ of file types
-  Provides file extension and MIME type inference
-  File discovery by extension or MIME type
-  File discovery by kind (image, video, audio…)
-  `Pluggable`_: add new custom type matchers
-  `Fast`_, even processing large files
-  Only first 261 bytes representing the max file header is required, so
   you can just `pass a list of bytes`_
-  Dependency free (just Python code, no C extensions, no libmagic
   bindings)
-  Cross-platform file recognition

Installation
------------

::

    pip install filetype

API
---

See `annotated API reference`_.

Declarative rule analysis
-------------------------

``filetype.analysis`` answers ambiguity questions before a real upload is
inspected.  Rules are a finite union of branches.  Each branch combines
fixed-offset byte assertions (with optional masks) and a length interval.
There is no substring search and no arbitrary Python in a rule.

.. code-block:: python

    from filetype.analysis import analyze_pair, audit, route
    from filetype.types import archive

    pair = analyze_pair(archive.Zip(), archive.Epub())
    pair.status             # 'intersects'
    pair.witness            # shortest common byte string
    pair.witness_length
    pair.overlap_offsets    # offsets constrained by both rules
    pair.b_subset_a         # every Epub match is also a Zip match
    pair.verification       # witness fed through the real matchers

``status`` is one of ``intersects``, ``disjoint`` or ``unprovable``.  A
``disjoint`` result is a proof; ``unprovable`` is not a safe replacement for
manual review.  ``witness`` is the shortest byte string found across every
pair of alternatives.  When matcher objects are available, the witness is
also executed through them and the result is kept in ``verification``.
``a_subset_b`` and ``b_subset_a`` are proof flags: ``True`` is proven while
``False`` means the opposite was not proven by this analysis.

Custom declarative rule packs use the same subset:

.. code-block:: python

    from filetype.declarative import branch, byte, rule
    from filetype.rules import register_rule

    rule_pack = rule('custom', [branch(
        byte(0, 0x99),
        byte(1, 0x01, mask=0x0F),
        min_length=4,
        max_length=32,
    )])
    register_rule(CustomMatcher, rule_pack)

``audit()`` returns all pairs, proven overlaps, proven disjoint pairs,
unprovable pairs and the matchers that need human review.  ``Router`` uses the
same analysis results for uploads.  It evaluates every matcher and never
chooses ``TYPES[0]`` to hide a multi-hit: an ambiguous upload has
``selected is None`` and keeps every hit in ``matches``.

.. code-block:: python

    from filetype.analysis import Router

    router = Router(precompute=True)  # build the ambiguity matrix up front
    report = router.audit()
    result = router.route(upload_bytes)
    if result.ambiguous:
        handle_all(result.matches)  # ordering cannot resolve this

Symbolic claims can be checked against a small exhaustive universe:

.. code-block:: python

    from filetype.analysis import exhaustive_verify
    result = exhaustive_verify(rule_a, rule_b, max_length=3, bit_width=2)
    result.ok, result.errors, result.common_witness

Matchers that still require manual review are reported explicitly by
``manual_review_rules()``.  They use adaptive parsing or unbounded search:
APNG chunk walking; HEIC, AVIF, MP4 and MOV ISO-BMFF brand/length parsing;
MKV and WebM DocType search; DOC, XLS and PPT OLE substring search; DOCX,
XLSX and PPTX ZIP entry routing; and recursive Zstandard skippable frames.

Examples
--------

Simple file type checking
^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: python

    import filetype

    def main():
        kind = filetype.guess('tests/fixtures/sample.jpg')
        if kind is None:
            print('Cannot guess file type!')
            return

        print('File extension: %s' % kind.extension)
        print('File MIME type: %s' % kind.mime)

    if __name__ == '__main__':
        main()

Supported types
---------------

Image
^^^^^

-  **dwg** - ``image/vnd.dwg``
-  **xcf** - ``image/x-xcf``
-  **jpg** - ``image/jpeg``
-  **jpx** - ``image/jpx``
-  **jxl** - ``image/jxl``
-  **png** - ``image/png``
-  **apng** - ``image/apng``
-  **gif** - ``image/gif``
-  **webp** - ``image/webp``
-  **cr2** - ``image/x-canon-cr2``
-  **tif** - ``image/tiff``
-  **bmp** - ``image/bmp``
-  **jxr** - ``image/vnd.ms-photo``
-  **psd** - ``image/vnd.adobe.photoshop``
-  **ico** - ``image/x-icon``
-  **heic** - ``image/heic``
-  **avif** - ``image/avif``
-  **qoi** - ``image/qoi``
-  **dds** - ``image/dds``

Video
^^^^^

-  **3gp** - ``video/3gpp``
-  **mp4** - ``video/mp4``
-  **m4v** - ``video/x-m4v``
-  **mkv** - ``video/x-matroska``
-  **webm** - ``video/webm``
-  **mov** - ``video/quicktime``
-  **avi** - ``video/x-msvideo``
-  **wmv** - ``video/x-ms-wmv``
-  **mpg** - ``video/mpeg``
-  **flv** - ``video/x-flv``

Audio
^^^^^

-  **aac** - ``audio/aac``
-  **mid** - ``audio/midi``
-  **mp3** - ``audio/mpeg``
-  **m4a** - ``audio/mp4``
-  **ogg** - ``audio/ogg``
-  **flac** - ``audio/x-flac``
-  **wav** - ``audio/x-wav``
-  **amr** - ``audio/amr``
-  **aiff** - ``audio/x-aiff``

Archive
^^^^^^^

-  **br** - ``application/x-brotli``
-  **rpm** - ``application/x-rpm``
-  **dcm** - ``application/dicom``
-  **epub** - ``application/epub+zip``
-  **zip** - ``application/zip``
-  **tar** - ``application/x-tar``
-  **rar** - ``application/x-rar-compressed``
-  **gz** - ``application/gzip``
-  **bz2** - ``application/x-bzip2``
-  **7z** - ``application/x-7z-compressed``
-  **xz** - ``application/x-xz``
-  **pdf** - ``application/pdf``
-  **exe** - ``application/x-msdownload``
-  **swf** - ``application/x-shockwave-flash``
-  **rtf** - ``application/rtf``
-  **eot** - ``application/octet-stream``
-  **ps** - ``application/postscript``
-  **sqlite** - ``application/x-sqlite3``
-  **nes** - ``application/x-nintendo-nes-rom``
-  **crx** - ``application/x-google-chrome-extension``
-  **cab** - ``application/vnd.ms-cab-compressed``
-  **deb** - ``application/x-deb``
-  **ar** - ``application/x-unix-archive``
-  **Z** - ``application/x-compress``
-  **lzo** - ``application/x-lzop``
-  **lz** - ``application/x-lzip``
-  **lz4** - ``application/x-lz4``
-  **zstd** - ``application/zstd``

Document
^^^^^^^^

-  **doc** - ``application/msword``
-  **docx** - ``application/vnd.openxmlformats-officedocument.wordprocessingml.document``
-  **odt** - ``application/vnd.oasis.opendocument.text``
-  **xls** - ``application/vnd.ms-excel``
-  **xlsx** - ``application/vnd.openxmlformats-officedocument.spreadsheetml.sheet``
-  **ods** - ``application/vnd.oasis.opendocument.spreadsheet``
-  **ppt** - ``application/vnd.ms-powerpoint``
-  **pptx** - ``application/vnd.openxmlformats-officedocument.presentationml.presentation``
-  **odp** - ``application/vnd.oasis.opendocument.presentation``

Font
^^^^

-  **woff** - ``application/font-woff``
-  **woff2** - ``application/font-woff``
-  **ttf** - ``application/font-sfnt``
-  **otf** - ``application/font-sfnt``

Application
^^^^^^^^^^^

-  **wasm** - ``application/wasm``

.. _Python: http://python.org
.. _magic numbers: https://en.wikipedia.org/wiki/Magic_number_(programming)#Magic_numbers_in_files
.. _filetype: https://github.com/h2non/filetype
.. _wide range: #supported-types
.. _Pluggable: #add-additional-file-type-matchers
.. _Fast: #benchmarks
.. _pass a list of bytes: #file-header
.. _annotated API reference: https://h2non.github.io/filetype.py/

.. |PyPI| image:: https://img.shields.io/pypi/v/filetype.svg?maxAge=2592000?style=flat-square
   :target: https://pypi.python.org/pypi/filetype
.. |Pyversions| image:: https://img.shields.io/pypi/pyversions/filetype.svg?style=flat-square
    :target: https://pypi.python.org/pypi/filetype
.. |API| image:: https://img.shields.io/badge/api-docs-green.svg
   :target: https://h2non.github.io/filetype.py
