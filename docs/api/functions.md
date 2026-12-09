---
layout: sub-navigation
sectionKey: API reference
eleventyNavigation:
    parent: API reference
order: 1
caption: API reference
title: Functions
---


## stream_unzip.stream_unzip

### Signature

```python
def stream_unzip(
    zipfile_chunks: Iterable[bytes],
    password: Optional[bytes]=None,
    chunk_size: int=65536,
    allow_zip64: bool=True,
    allowed_encryption_mechanisms: Container=(
        stream_unzip.NO_ENCRYPTION,
        stream_unzip.ZIP_CRYPTO,
        stream_unzip.AE_1,
        stream_unzip.AE_2,
        stream_unzip.AES_128,
        stream_unzip.AES_192,
        stream_unzip.AES_256,
    ),
) -> Generator[Tuple[bytes, int, Generator[bytes, Any, None]], Any, None]:
```

<hr class="govuk-section-break govuk-section-break--l">

### Parameters

| Name                                    | Type            | Description
| --------------------------------------- | --------------- | -------------------------------------
| zipfile_chunks                          | Iterable[bytes] | The raw bytes of the ZIP
| password                                | Optional[bytes] | The password for all member files of the ZIP
| chunk_size                              | int             | How many bytes to fetch from `zipfile_chunks` before attempting to process them
| allow_zip64                             | bool            | Whether to allow ZIP64 member files.
| allowed_<wbr>encryption_<wbr>mechanisms | Container       | The allowed encryption mechanisms of the ZIP. If a member file with an encryption type is encountered an exception is thrown. See [Encryption types](/api/encryption-types/) for more details.


### Returns

#### Type

Generator[Tuple[bytes, int, Generator[bytes, Any, None]], Any, None]

#### Type

Each item yielded by the generator is a member file, which is a tuple of file name, size in bytes of the member file, and a generator of the bytes of the member file.

<hr class="govuk-section-break govuk-section-break--l govuk-section-break--visible">

### Raises

See [Exception hierarchy](/api/exception-hierarchy/) for the possible exceptions that can be raised. Exceptions raised from iterating the `zipfile_chunks` iterable are passed through to client code unchanged.

<hr class="govuk-section-break govuk-section-break--l govuk-section-break--visible">

## ZIP message boundaries

`stream_unzip.ZipArchiveConsumer` composes the normal streaming member parser with an outer-stream boundary parser. It accepts the same one-pass chunk iterable as `stream_unzip` and yields the same `(name, size, body)` tuples:

```python
from stream_unzip import ZipArchiveConsumer

consumer = ZipArchiveConsumer(chunks)
for name, size, body in consumer:
    data = b"".join(body)

report = consumer.report
archive_end = report.archive_end
receipt = report.receipt
```

`archive_end` is the zero-based offset immediately after the End of Central Directory record and its ZIP comment. Bytes after that offset, such as an 18-byte delivery receipt appended to the ZIP, are available as `report.receipt` or `consumer.receipt`. The boundary parser retains only a bounded tail window (128 KiB by default) and does not seek or re-read the source.

For boundary inspection without decompressing members, use `inspect_zip_boundary(chunks)`, `find_zip_boundary(chunks)`, or `zip_archive_end_offset(chunks)`. To combine the low-level observer directly with `stream_unzip`, pass a `ZipBoundaryTee` as the chunk iterable and call `finish()` after the member stream is exhausted; `remaining_chunks()` yields bytes after the verified archive end.

When the ZIP tail is truncated or its EOCD structure is inconsistent, member bodies that completed without an integrity error remain in `report.verified_files`, while `report.unrecognized_tail` gives the absolute start and end offsets and original bytes of the unresolved suffix. `report.status` is `complete`, `partial`, or `failed`; `report.boundary.status` is one of `complete`, `truncated`, `invalid`, or `not_found`.

<hr class="govuk-section-break govuk-section-break--l">

## stream_unzip.async_stream_unzip

### Signature

```python
async def async_stream_unzip(
    chunks: AsyncIterable[bytes],
    password: Optional[bytes]=None,
    chunk_size: int=65536,
    allow_zip64: bool=True,
    allowed_encryption_mechanisms: Container=(
        stream_unzip.NO_ENCRYPTION,
        stream_unzip.ZIP_CRYPTO,
        stream_unzip.AE_1,
        stream_unzip.AE_2,
        stream_unzip.AES_128,
        stream_unzip.AES_192,
        stream_unzip.AES_256,
    ),
) -> AsyncGenerator[Tuple[bytes, int, AsyncGenerator[bytes, None]], None]:
```

<hr class="govuk-section-break govuk-section-break--l">

### Parameters

| Name                                    | Type                 | Description
| --------------------------------------- | -------------------- | -------------------------------------
| chunks                                  | AsyncIterable[bytes] | The raw bytes of the ZIP
| password                                | Optional[bytes]      | The password for all member files of the ZIP
| chunk_size                              | int                  | How many bytes to fetch from `zipfile_chunks` before attempting to process them
| allow_zip64                             | bool                 | Whether to allow ZIP64 member files.
| allowed_<wbr>encryption_<wbr>mechanisms | Container            | The allowed encryption mechanisms of the ZIP. If a member file with an encryption type is encountered an exception is thrown. See [Encryption types](/api/encryption-types/) for more details.


### Returns

#### Type

AsyncGenerator[Tuple[bytes, int, AsyncGenerator[bytes, None]], None]

#### Description

Each item yielded by the async generator is a member file, which is a tuple of file name, size in bytes of the member file, and a async generator of the bytes of the member file.

<hr class="govuk-section-break govuk-section-break--l govuk-section-break--visible">

### Raises

See [Exception hierarchy](/api/exception-hierarchy/) for the possible exceptions that can be raised. Exceptions raised from iterating the `zipfile_chunks` iterable are passed through to client code unchanged.
