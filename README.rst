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
-  Offline delivery proofs binding type, policy revision and content identity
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

Offline delivery proofs
^^^^^^^^^^^^^^^^^^^^^^^

An upload service often checks a format in memory before writing it, then
hands only the storage path to a backend worker.  ``filetype`` can issue a
JSON-compatible proof that both sides can check offline.  It contains:

- the detected input (MIME type, extension and matcher);
- the inspected header and full input digests;
- the detection-policy revision (matcher table, package version and header
  length);
- the final content identity that the persisted object must have.

.. code-block:: python

    import filetype

    # Upload stage: decide the format from the in-memory buffer.
    proof = filetype.issue_proof(upload_bytes)
    proof.save('proof.json')

    # Persist the same bytes and pass the path to the backend stage.
    with open(storage_path, 'wb') as fp:
        fp.write(upload_bytes)

    # Backend stage: re-read the stored object and check all three parts.
    result = filetype.verify_proof('proof.json', storage_path)
    if not result:
        # Any mismatch means the object must be reviewed again.
        raise filetype.ReviewRequiredError(result)

Backends that process the object themselves should use
``filetype.read_verified_bytes(proof, path)`` or
``filetype.open_verified(proof, path)``.  They verify the exact bytes or open
handle that is returned, avoiding a race between verification and processing.

Type equality is not sufficient by itself.  A proof that only says
``image/png`` is rejected as ``insufficient`` even when the stored object is a
PNG.  If the object's bytes are replaced, the full content digest no longer
matches and verification returns ``content_replaced`` with
``review_required=True``; the same happens after a matcher-policy revision
changes (``policy_changed``).

For an acceptance check, create two small samples of the same format::

    proof = filetype.issue_proof(sample_a)
    assert filetype.verify_proof(proof, sample_a_path)
    assert not filetype.verify_proof(proof, sample_b_path)

Both samples are correctly detected as the same type, but only sample A has
the content identity authorized by the proof.  A successful review produces a
fresh proof and records the invalidated one:

.. code-block:: python

    new_proof = filetype.reaudit(sample_b, previous=proof)
    assert new_proof['supersedes'] == proof.proof_id

The same flow is available from the command line, without network access::

    python -m filetype.proof issue sample-a.png -o proof.json
    python -m filetype.proof verify proof.json sample-a.png
    python -m filetype.proof verify proof.json sample-b.png

``verify`` exits with status 0 only when the type, policy revision and final
content identity all match.  Pass ``--json`` for a machine-readable report and
``--key`` to use an optional HMAC-SHA256 shared secret.

By default the proof records the built-in matcher-policy revision and the
verifier compares it with the currently installed policy.  If an application
pins its own upload-policy label, pass the same ``policy_revision`` value to
both ``issue_proof`` and ``verify_proof``; the CLI exposes it as
``--policy-revision``.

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
