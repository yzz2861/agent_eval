---
layout: sub-navigation
sectionKey: Get started
order: 1
title: Get started
---


## Prerequisites

Python 3.8+


## Installation

You can install stream-unzip and its dependencies from [PyPI](https://pypi.org/project/stream-unzip/) using pip.

```shell
pip install stream-unzip
```

This installs the latest version of stream-unzip, and the latest compatible version of all of its dependencies.

To avoid unexpected changes as new versions are released you can pin to a specific version of stream-unzip. [Poetry](https://python-poetry.org/) or [pip-tools](https://pip-tools.readthedocs.io/en/latest/) are popular tools that can be used for this.


## Usage

A single function is exposed, `stream_unzip`, that takes a single argument: an iterable that should yield the bytes of a ZIP file [with no zero-length chunks]. It returns an iterable, where each yielded item is a tuple of the file name, file size [`None` if this is not known], and another iterable itself yielding the unzipped bytes of that file.

```python
from stream_unzip import stream_unzip
import httpx

def zipped_chunks():
    # Iterable that yields the bytes of a zip file
    with httpx.stream('GET', 'https://www.example.com/my.zip') as r:
        yield from r.iter_bytes(chunk_size=65536)

for file_name, file_size, unzipped_chunks in stream_unzip(zipped_chunks()):
    # unzipped_chunks must be iterated to completion or UnfinishedIterationError will be raised
    for chunk in unzipped_chunks:
        print(chunk)
```

If a member is not needed, explicitly abandon its remaining body with `skip()` (or
the generator-style `close()`). The rest of the compressed body is still consumed
through the normal decoder, so the input is read only once and the next member can
be read from the correct position:

```python
for file_name, file_size, unzipped_chunks in stream_unzip(zipped_chunks()):
    if file_name != b'keep.dat':
        result = unzipped_chunks.skip()
        if result.error is not None:
            print('skipped invalid member:', file_name, result.error)
        continue
    for chunk in unzipped_chunks:
        print(chunk)
```

Explicitly skipping records the member as skipped, including its integrity status,
without raising `UnfinishedIterationError`. A caller that moves to the next member
without reading or skipping the current body still gets the original error.

The file name and file size are extracted as reported from the file. If you don't trust the creator of the ZIP file, these should be treated as untrusted input.
